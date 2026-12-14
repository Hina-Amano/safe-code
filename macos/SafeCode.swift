import AppKit
import WebKit
import Security
import UserNotifications

private let bundleID = "org.safecode.desktop"
private let safeCodeVersion = "0.5.5"
private enum AppError: LocalizedError {
    case message(String)
    case keychainCancelled
    var errorDescription: String? {
        switch self {
        case .message(let text): return text
        case .keychainCancelled: return "未获得钥匙串授权，仍可手动填写服务器登录信息。"
        }
    }
}
private enum NativeDiagnosticOperation: String {
    case loginRestore="login_restore", accountCustomization="account_customization"
    case desktopKeyEnable="desktop_key_enable", desktopKeyDisable="desktop_key_disable", desktopKeyRestore="desktop_key_restore"
    case desktopLaunch="desktop_launch"
}
private func json(_ value: Any) -> String {
    guard JSONSerialization.isValidJSONObject(value), let data = try? JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed, .sortedKeys]), let string = String(data: data, encoding: .utf8) else { return "null" }; return string
}
private func jsString(_ value: String) -> String { String(json([value]).dropFirst().dropLast()) }
private func keychainSecret(allowPrompt: Bool, allowCreate: Bool) throws -> Data {
    if let digest=Bundle.main.object(forInfoDictionaryKey:"SafeCodeLocalKeychainReaderSHA256") as? String {
        return try readThroughLocalTrialHelper(digest:digest,allowPrompt:allowPrompt)
    }
    if !allowPrompt {
        // Existing keys use the macOS login keychain, which has its own interaction setting.
        var previous = DarwinBoolean(false)
        guard SecKeychainGetUserInteractionAllowed(&previous) == errSecSuccess,
              SecKeychainSetUserInteractionAllowed(false) == errSecSuccess else {
            throw AppError.message("暂时无法静默访问 macOS 钥匙串。")
        }
        defer { _ = SecKeychainSetUserInteractionAllowed(previous.boolValue) }
        return try readKeychainSecret(allowCreate: allowCreate)
    }
    return try readKeychainSecret(allowCreate: allowCreate)
}
private func readKeychainSecret(allowCreate: Bool) throws -> Data {
    let query: [String: Any] = [kSecClass as String:kSecClassGenericPassword, kSecAttrService as String:bundleID, kSecAttrAccount as String:"local-encryption-v1", kSecReturnData as String:true, kSecMatchLimit as String:kSecMatchLimitOne]
    var result: CFTypeRef?; let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecSuccess, let data = result as? Data, data.count == 32 { return data }
    if status == errSecItemNotFound && !allowCreate {
        throw AppError.message("找不到原来的钥匙串密钥，已保留本机加密数据。")
    }
    if status == errSecUserCanceled { throw AppError.keychainCancelled }
    guard status == errSecItemNotFound else { throw AppError.message("未获得钥匙串授权，仍可手动填写服务器登录信息。") }
    var data = Data(count:32); let random = data.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
    guard random == errSecSuccess else { throw AppError.message("无法生成本机加密密钥。") }
    let item: [String:Any] = [kSecClass as String:kSecClassGenericPassword, kSecAttrService as String:bundleID, kSecAttrAccount as String:"local-encryption-v1", kSecValueData as String:data, kSecAttrAccessible as String:kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
    let added = SecItemAdd(item as CFDictionary,nil)
    guard added == errSecSuccess else { throw AppError.message("无法保存本机钥匙串密钥（\(added)）。") }; return data
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKScriptMessageHandler, WKNavigationDelegate, WKUIDelegate {
    private var window: NSWindow!
    private var pendingWebsiteTrial: String?
    private var web: WKWebView!
    func application(_ application:NSApplication,open urls:[URL]) {
        let prefix="safecode://trial/open/"
        guard urls.count==1, let url=urls.first?.absoluteString, url.hasPrefix(prefix) else{return}
        let code=String(url.dropFirst(prefix.count))
        guard code.utf8.count==43, code.range(of:"^[A-Za-z0-9_-]{43}$",options:.regularExpression) != nil else{return}
        pendingWebsiteTrial=code
        if web != nil { showMain(); presentWebsiteTrial() }
    }
    private func presentWebsiteTrial() {
        guard let code=pendingWebsiteTrial, web?.url?.standardizedFileURL==index.standardizedFileURL else{return}
        web.evaluateJavaScript("typeof window.safeCodeWebsiteTrial === 'function'") { [weak self] ready,_ in
            guard let self=self, ready as? Bool==true, self.pendingWebsiteTrial==code,
                self.web.url?.standardizedFileURL==self.index.standardizedFileURL else{return}
            self.pendingWebsiteTrial=nil
            self.web.evaluateJavaScript("void window.safeCodeWebsiteTrial('\(code)')")
        }
    }
    private var backend: Process?
    private var stdin: FileHandle?
    private var readBuffer = Data()
    private var completions: [String:(Result<Any,Error>)->Void] = [:]
    private var statusItem: NSStatusItem!
    private let popover = NSPopover()
    private var trayWeb: WKWebView!
    private var gatewayWeb: WKWebView?
    private var gatewayPage: URL { resources.appendingPathComponent("Web/web/gateway.html").absoluteURL }
    private var capturingTray = false
    private var trayReady = false
    private var trayState: [String:Any] = ["apiMode":false]
    private var trayPage: URL { resources.appendingPathComponent("Web/web/tray.html") }
    private var quitting = false, shutdownPending = false, ready = false
    private let notifications = DesktopNotifications()
    private var directory = URL(fileURLWithPath:NSHomeDirectory()).appendingPathComponent("Library/Application Support/Safe Code", isDirectory:true)
    private var resources: URL { Bundle.main.resourceURL! }
    private var index: URL { resources.appendingPathComponent("Web/web/index.html") }
    private func isAppPage(_ url: URL) -> Bool {
        url.isFileURL && url.standardizedFileURL.path == index.standardizedFileURL.path
    }
    private var smokeOutput: URL?
    private var captureSmokeScreenshots: Bool { ProcessInfo.processInfo.arguments.contains("--smoke-screenshots") }
    private var servicesWindow: NSWindow?
    private var servicesWeb: WKWebView?
    private var gatewayWindow: NSWindow?
    private var gatewayPanel: GatewayPanel?
    private var gatewayContext: String?
    private var gatewayFromKey = false
    private var gatewayMutationPending = false
    private var gatewayOpening = false
    private struct DialogSpec {
        let id: String
        let title: String
        let size: NSSize
    }
    private var dialogWindows: [(id: String, window: NSWindow)] = []
    private var requestedDialogs: [DialogSpec] = []
    private var takingDialogSnapshot = false
    private var dialogHost: NSWindow { dialogWindows.last?.window ?? window }
    private var didRunSmoke = false
    private var encryptionKey: Data?
    private var unlockingSecrets = false
    private var hasSavedLogin: Bool { hasLocalFile("login.aes") || hasLocalFile("login.aes.previous") }
    private var hasDesktopKey: Bool { hasLocalFile("desktop-key.state") }
    private var hasEncryptedData: Bool {
        if hasSavedLogin || hasDesktopKey || hasLocalFile("desktop-key-list.state") || hasLocalFile("desktop-ssh.aes") { return true }
        let drafts = directory.appendingPathComponent("account-drafts",isDirectory:true)
        return (try? FileManager.default.contentsOfDirectory(atPath:drafts.path))?.contains(where:{$0.hasSuffix(".aes")}) == true
    }
    private func hasLocalFile(_ name:String) -> Bool {
        FileManager.default.fileExists(atPath:directory.appendingPathComponent(name).path)
    }
    private var restarted = false
    private var isolated = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        do {
            let args = CommandLine.arguments
            if let i = args.firstIndex(of:"--smoke-test"), args.count > i+1 {
                isolated=true;smokeOutput=URL(fileURLWithPath:args[i+1]);directory=smokeOutput!.deletingLastPathComponent().appendingPathComponent("isolated-data",isDirectory:true)
            }
            if let i=args.firstIndex(of:"--preview-sandbox"),args.count>i+1 {isolated=true;directory=URL(fileURLWithPath:args[i+1],isDirectory:true)}
            if !isolated, let existing=NSRunningApplication.runningApplications(withBundleIdentifier:bundleID).first(where:{$0.processIdentifier != ProcessInfo.processInfo.processIdentifier}) { existing.activate(options:[.activateAllWindows]); NSApp.terminate(nil);return }
            try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
            for event in [NSWorkspace.willSleepNotification,NSWorkspace.didWakeNotification] {
                NSWorkspace.shared.notificationCenter.addObserver(forName:event,object:nil,queue:.main) { [weak self] _ in
                    Task { @MainActor in self?.request("desktopKey.invalidate") { _ in } }
                }
            }
            if !isolated {
                NSWorkspace.shared.notificationCenter.addObserver(forName:NSWorkspace.didActivateApplicationNotification,
                    object:nil,queue:.main) { [weak self] event in
                    let app = event.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
                    if app?.bundleIdentifier == "com.anthropic.claudefordesktop" {
                        Task { @MainActor in self?.wakeHistoryPrefetch() }
                    }
                }
            }
            makeMenu(); makeWindow(); makeStatus()
            if !isolated { notifications.configure { [weak self] in self?.showMain() } }
            if !isolated {
                encryptionKey=try? keychainSecret(allowPrompt:false,allowCreate:!hasEncryptedData)
            }
            try startBackend()
            web.loadFileURL(index,allowingReadAccessTo:resources.appendingPathComponent("Web",isDirectory:true))
            window.makeKeyAndOrderFront(nil);NSApp.activate(ignoringOtherApps:true)
        } catch { fail(error.localizedDescription); NSApp.terminate(nil) }
    }
    func applicationDidBecomeActive(_ notification: Notification) { wakeHistoryPrefetch() }
    private func wakeHistoryPrefetch() {
        guard !isolated, backend != nil else {return}
        request("desktopKey.prefetchHistory") { _ in }
    }
    private func makeMenu() {
        let main=NSMenu();let app=NSMenu();let root=NSMenuItem();root.submenu=app;main.addItem(root)
        app.addItem(withTitle:"关于 Safe Code",action:#selector(about),keyEquivalent:"")
        app.addItem(withTitle:"更新与反馈",action:#selector(openServices),keyEquivalent:"").target=self
        app.addItem(.separator());app.addItem(withTitle:"显示主界面",action:#selector(showMain),keyEquivalent:"0")
        app.addItem(withTitle:"关闭窗口",action:#selector(closeKeyWindow),keyEquivalent:"w").target=self
        app.addItem(withTitle:"隐藏 Safe Code",action:#selector(NSApplication.hide(_:)),keyEquivalent:"h")
        app.addItem(.separator());app.addItem(withTitle:"安全退出",action:#selector(quit),keyEquivalent:"q").target=self
        let edit=NSMenu(title:"编辑");let editItem=NSMenuItem(title:"编辑",action:nil,keyEquivalent:"");editItem.submenu=edit;main.addItem(editItem)
        for (name,selector,key) in [("撤销",Selector(("undo:")),"z"),("剪切",#selector(NSText.cut(_:)),"x"),("复制",#selector(NSText.copy(_:)),"c"),("粘贴",#selector(NSText.paste(_:)),"v"),("全选",#selector(NSText.selectAll(_:)),"a")] {edit.addItem(withTitle:name,action:selector,keyEquivalent:key)}
        NSApp.mainMenu=main
    }
    private var shim: String { """
        window.__safeCodeDesktop=true;window.__safeCodePlatform='macos';
        window.chrome={webview:{postMessage:m=>window.webkit.messageHandlers.native.postMessage(m)}};
        if(!crypto.randomUUID)crypto.randomUUID=()=>{const b=new Uint8Array(16);crypto.getRandomValues(b);b[6]=(b[6]&15)|64;b[8]=(b[8]&63)|128;const h=[...b].map(x=>x.toString(16).padStart(2,'0')).join('');return h.slice(0,8)+'-'+h.slice(8,12)+'-'+h.slice(12,16)+'-'+h.slice(16,20)+'-'+h.slice(20)};
        document.addEventListener('click',e=>{if(!window.safeCodeNativeReady&&!e.target.closest?.('[data-safe-code-startup-close]')){e.preventDefault();e.stopImmediatePropagation();}},true);
        document.addEventListener('DOMContentLoaded',()=>{if(!window.safeCodeNativeReady){document.body.innerHTML='<p style="padding:32px;font:14px system-ui">客户端界面未能加载，请检查应用是否完整。</p>';}});
        """ }
    private func configuration(services: Bool=false) -> WKWebViewConfiguration {
        let config=WKWebViewConfiguration();config.websiteDataStore = .nonPersistent()
        config.preferences.javaScriptCanOpenWindowsAutomatically=false
        config.userContentController.add(self,name:"native")
        config.userContentController.addUserScript(WKUserScript(source:shim,injectionTime:.atDocumentStart,forMainFrameOnly:true))
        let flag=services ? "window.__safeCodeServicesWindow=true" : "window.__safeCodeNativeDialogs=true"
        config.userContentController.addUserScript(WKUserScript(source:flag,injectionTime:.atDocumentStart,forMainFrameOnly:true))
        return config
    }
    private var deferredLayout: (layout: String, wide: Bool)?
    func windowDidResize(_ notification: Notification) {
        guard let resized = notification.object as? NSWindow, resized === window,
              let next = deferredLayout, !window.styleMask.contains(.fullScreen), !window.isZoomed else { return }
        resizeMainWindow(layout: next.layout, wide: next.wide)
    }
    func windowDidExitFullScreen(_ notification: Notification) { windowDidResize(notification) }

    private func resizeMainWindow(layout: String, wide: Bool) {
        if window.styleMask.contains(.fullScreen) || window.isZoomed {
            deferredLayout = (layout, wide)
            return
        }
        deferredLayout = nil
        guard let area = window.screen?.visibleFrame else { return }
        // Each screen opens at a size that shows all of it and cannot shrink below the size
        // its layout was designed for (the workspace sidebar, cards and footers stay intact).
        let size: NSSize
        let minimum: NSSize
        switch layout {
        case "connecting": size = NSSize(width: 535, height: 66); minimum = size
        case "failed": size = NSSize(width: 535, height: 128); minimum = size
        case "identity": size = NSSize(width: 520, height: 350); minimum = size
        case "api": size = NSSize(width: 720, height: 740); minimum = NSSize(width: 660, height: 495)
        default:
            size = wide ? NSSize(width: 900, height: 700) : NSSize(width: 360, height: 536)
            minimum = wide ? NSSize(width: 820, height: 680) : size
        }
        let old = window.frame
        let visible = window.contentRect(forFrameRect: area)
        window.contentMinSize = NSSize(width: min(minimum.width, visible.width), height: min(minimum.height, visible.height))
        var frame = window.frameRect(forContentRect: NSRect(origin: .zero, size: size))
        frame.size.width = min(frame.width, area.width)
        frame.size.height = min(frame.height, area.height)
        frame.origin.x = min(max(old.midX - frame.width / 2, area.minX), area.maxX - frame.width)
        frame.origin.y = min(max(old.midY - frame.height / 2, area.minY), area.maxY - frame.height)
        window.setFrame(frame, display: true)
    }

    private func makeWindow() {
        window=NSWindow(contentRect:NSRect(x:0,y:0,width:360,height:536),styleMask:[.titled,.closable,.miniaturizable,.resizable],backing:.buffered,defer:false)
        window.title=isolated ? "Safe Code · 隔离预览":"Safe Code";window.contentMinSize=NSSize(width:360,height:536);window.center();window.delegate=self;window.isReleasedWhenClosed=false
        web=WKWebView(frame:.zero,configuration:configuration());web.navigationDelegate=self;web.uiDelegate=self
        window.contentView=web
    }
    private func makeStatus() {
        statusItem=NSStatusBar.system.statusItem(withLength:NSStatusItem.squareLength)
        if let button = statusItem.button {
            if let icon = NSImage(systemSymbolName:"terminal",accessibilityDescription:"Safe Code") {
                icon.isTemplate = true
                button.image = icon
            } else {
                button.title = "SC"
            }
            button.toolTip = "Safe Code"
            button.setAccessibilityLabel("Safe Code")
            button.target = self
            button.action = #selector(toggleStatus)
            button.sendAction(on:[.leftMouseUp, .rightMouseUp])
        }
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.add(self,name:"tray")
        trayWeb = WKWebView(frame:NSRect(x:0,y:0,width:388,height:220),configuration:config)
        trayWeb.navigationDelegate = self
        let controller = NSViewController()
        controller.view = trayWeb
        popover.contentViewController = controller
        popover.behavior = .transient
        popover.contentSize = trayWeb.frame.size
        trayWeb.loadFileURL(trayPage,allowingReadAccessTo:trayPage)
    }
    private func renderTray(opened:Bool = false) {
        guard !capturingTray, trayReady, popover.isShown else { return }
        trayWeb.evaluateJavaScript("window.trayStatus("+json(trayState)+","+(opened ? "true":"false")+")")
    }
    private func trayAction(_ args:[String:Any]) {
        switch args["op"] as? String {
        case "ready": trayReady = true; renderTray(opened:true)
        case "size":
            if let h = args["height"] as? CGFloat, h.isFinite {
                popover.contentSize = NSSize(width:388,height:min(max(120,h),NSScreen.main?.visibleFrame.height ?? 655))
            }
        case "home": showMain()
        case "close": popover.performClose(nil)
        case "quit": quit()
        case "reconnect": reconnect()
        case "keys","balance":
            guard !capturingTray, popover.isShown, trayState["apiMode"] as? Bool == true, let generation = args["generation"] as? Int else { return }
            let listing = args["op"] as? String == "keys"
            let index = args["index"] as? Int ?? -1
            let key = args["id"] as? String ?? ""
            let reply: (Result<Any,Error>)->Void = { [weak self] result in
                guard let self else { return }
                let callback = listing ? "trayKeys(\(generation),":"trayBalance(\(generation),\(index),"
                let value: Any
                switch result {
                case .success(let data): value=data
                case .failure: value=listing && self.encryptionKey == nil && !self.isolated
                    ? ["locked":true] as Any : NSNull()
                }
                self.trayWeb.evaluateJavaScript(callback+json(value)+")")
            }
            if listing && args["interactive"] as? Bool == true && !isolated {
                withUnlockedSecrets(diagnostic:.desktopKeyRestore,reply:reply) {
                    self.request("desktopKey.list",completion:$0)
                }
            } else {
                request(listing ? "desktopKey.list":"desktopKey.savedBalance",listing ? [:]:["id":key],completion:reply)
            }
        default: break
        }
    }
    private func startBackend() throws {
        let process=Process();process.executableURL=Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/Core/SafeCode.MacBackend")
        process.arguments=["--data-directory",directory.path]
        var env=ProcessInfo.processInfo.environment;env["DOTNET_CLI_TELEMETRY_OPTOUT"]="1";process.environment=env
        let input=Pipe(),output=Pipe();process.standardInput=input;process.standardOutput=output;process.standardError=FileHandle.nullDevice
        stdin=input.fileHandleForWriting
        output.fileHandleForReading.readabilityHandler={ [weak self] handle in
            let data=handle.availableData
            if data.isEmpty {handle.readabilityHandler=nil;return}
            DispatchQueue.main.async {self?.receive(data)}
        }
        process.terminationHandler={ [weak self] p in DispatchQueue.main.async {
            guard let self=self,!self.quitting else{return}
            self.ready=false;self.stdin=nil;self.readBuffer.removeAll()
            let replies=Array(self.completions.values);self.completions.removeAll()
            for reply in replies{reply(.failure(AppError.message("连接核心已退出，请重新连接服务器。")))}
            if self.smokeOutput != nil {self.fail("连接核心异常退出，状态码 \(p.terminationStatus)。");self.quitting=true;NSApp.terminate(nil);return}
            if !self.restarted {
                self.restarted=true
                do {try self.startBackend()} catch {self.fail(error.localizedDescription)}
            }
            self.fail("连接核心已退出，加密通道已断开。已尝试恢复核心并撤销残留本机控制授权；请重新连接服务器，检查挂载状态。")
        }}
        try process.run();backend=process
        var boot:[String:Any]=["offline":isolated]
        if let encryptionKey { boot["key"]=encryptionKey.base64EncodedString() }
        try stdin?.write(contentsOf:Data((json(boot)+"\n").utf8))
    }
    private func send(_ message:[String:Any]) {
        do {guard backend?.isRunning==true,let stdin=stdin else{throw AppError.message("客户端核心未运行。")};try stdin.write(contentsOf:Data((json(message)+"\n").utf8))}
        catch {if let id=message["id"] as? String {if let reply=completions.removeValue(forKey:id){reply(.failure(error))}else{answer(id,error:error.localizedDescription)}}}
    }
    private func request(_ op:String,_ args:[String:Any]=[:],deadline:(seconds:TimeInterval,message:String)?=nil,completion:@escaping(Result<Any,Error>)->Void) {
        let id="native-"+UUID().uuidString;completions[id]=completion;send(["id":id,"op":op,"args":args])
        if let deadline {
            DispatchQueue.main.asyncAfter(deadline:.now()+deadline.seconds){[weak self] in
                self?.completions.removeValue(forKey:id)?(.failure(AppError.message(deadline.message)))
            }
        }
    }
    private func receive(_ data:Data) {
        readBuffer.append(data)
        while let newline=readBuffer.firstIndex(of:10) {
            let line=readBuffer.prefix(upTo:newline);readBuffer.removeSubrange(...newline)
            guard let message=(try? JSONSerialization.jsonObject(with:line)) as? [String:Any] else{continue}
            if let id=message["id"] as? String {
                if let reply=completions.removeValue(forKey:id) {if let error=message["error"] as? String {reply(.failure(AppError.message(error)))}else{reply(.success(message["result"] ?? NSNull()))}}
                else {web.evaluateJavaScript("window.safeCodeNativeResponse?.("+json(message)+")",completionHandler:nil)}
                continue
            }
            switch message["type"] as? String {
            case "ready":ready=true
            case "logs":web.evaluateJavaScript("window.safeCodeNativeLogs?.("+json(message["lines"] ?? [])+")",completionHandler:nil)
            case "status":updateStatus(message)
            case "updateProgress":(servicesWeb ?? web).evaluateJavaScript("window.safeCodeUpdateProgress?.(\(message["done"] ?? 0),\(message["total"] ?? 0))",completionHandler:nil)
            case "openUrl":if let raw=message["url"] as? String{openURL(raw)}
            case "openFile":if let raw=message["path"] as? String{openFile(raw)}
            default:break
            }
        }
    }
    private func answer(_ id:String,_ result:Any=NSNull(),error:String?=nil,in view:WKWebView?=nil) {
        let response:[String:Any]=["id":id,"result":result,"error":error ?? NSNull()]
        (view ?? web).evaluateJavaScript("window.safeCodeNativeResponse?.("+json(response)+")",completionHandler:nil)
    }
    func userContentController(_ userContentController: WKUserContentController,didReceive message:WKScriptMessage) {
        if message.webView === trayWeb {
            if message.name == "tray", message.frameInfo.isMainFrame, message.frameInfo.request.url?.standardizedFileURL == trayPage.standardizedFileURL,
               let args = message.body as? [String:Any] { trayAction(args) }
            return
        }
        if let view=message.webView,view===gatewayWeb {
            guard message.frameInfo.isMainFrame,let url=message.frameInfo.request.url,isGatewayPage(url),
                  let body=message.body as? [String:Any],let id=body["id"] as? String,
                  let op=body["op"] as? String,let args=body["args"] as? [String:Any] else{return}
            if op=="copy",let value=args["text"] as? String {
                NSPasteboard.general.clearContents()
                answer(id,NSPasteboard.general.setString(value,forType:.string),in:view)
            } else if op=="safeCodeApi.manage",let action=args["action"] as? String {
                manageGateway(action,args){[weak self,weak view] result in
                    guard let self,let view,view===self.gatewayWeb else{return}
                    switch result {
                    case .success(let value):self.answer(id,value,in:view)
                    case .failure(let error):self.answer(id,error:error.localizedDescription,in:view)
                    }
                }
            }
            return
        }
        guard message.frameInfo.isMainFrame,let source=message.frameInfo.request.url,isAppPage(source),let body=message.body as? [String:Any] else{return}
        guard let id=body["id"] as? String,let op=body["op"] as? String,let args=body["args"] as? [String:Any] else{return}
        if let view=message.webView,view===servicesWeb {
            let allowed=["services.preferences","services.consent","diagnostics.consent","updates.check","updates.download","updates.install","feedback.send"]
            guard allowed.contains(op) else{return}
            serviceRequest(op,args,id:id,from:view)
            return
        }
        guard message.webView===web else{return}
        switch op {
        case "desktop.credentials" where smokeOutput != nil:
            answer(id,["ip":"203.0.113.24","port":3389,"username":"demo-workspace","password":"Demo-Password-Only"])
        case "desktop":
            openRemoteDesktop(replyID:id)
        case "login.restoreAvailable":answer(id,!isolated && encryptionKey==nil && hasSavedLogin)
        case "login.servers":
            guard !isolated && hasSavedLogin else { answer(id,[] as [Any]); return }
            withUnlockedSecrets(replyID:id,diagnostic:.loginRestore){self.request(op,args,completion:$0)}
        case "login.restoreSaved":
            guard !isolated && hasSavedLogin else{answer(id);return}
            withUnlockedSecrets(replyID:id,diagnostic:.loginRestore){self.request("login.restoreSaved",completion:$0)}
        case "account.draft.get" where !isolated && args["interactive"] as? Bool == true && encryptionKey==nil:
            request(op,args){[weak self] result in
                guard let self=self else{return}
                if case .failure(let error)=result,error.localizedDescription=="本机加密数据尚未解锁。" {
                    self.withUnlockedSecrets(replyID:id,diagnostic:.accountCustomization){self.request(op,args,completion:$0)}
                }else{self.answer(id,with:result)}
            }
        case "desktopKey.list","desktopKey.save","desktopKey.websiteTrial":
            withUnlockedSecrets(replyID:id,diagnostic:.desktopKeyRestore){self.request(op,args,completion:$0)}
        case "account.draft.save","desktopKey.enable":
            withUnlockedSecrets(replyID:id,diagnostic:op=="desktopKey.enable" ? .desktopKeyEnable : .accountCustomization){self.request(op,args,completion:$0)}
        case "desktopKey.status" where smokeOutput != nil:
            answer(id,["configured":false,"running":false])
        case "desktopKey.status","desktopKey.disable":
            if hasDesktopKey && (op=="desktopKey.disable" || args["interactive"] as? Bool == true) {
                withUnlockedSecrets(replyID:id,diagnostic:op=="desktopKey.disable" ? .desktopKeyDisable : .desktopKeyRestore){self.request(op,args,completion:$0)}
            }else{send(body)}
        case "claudeDesktop.language":
            let action = args["action"] as? String ?? "status"
            let running = NSRunningApplication.runningApplications(withBundleIdentifier: "com.anthropic.claudefordesktop").contains { !$0.isTerminated }
            let resources = installedClaudeDesktop().flatMap { Bundle(url: $0)?.resourceURL }
            request(op, ["action": action, "running": running, "resources": resources?.path ?? ""]) {
                self.answer(id, with: $0)
            }
        case "claudeDesktop.open","claudeDesktop.reopen":
            openClaudeDesktop(replyID:id,restart:op=="claudeDesktop.reopen")
        case "secrets.initialize":answer(id,error:"仅原生客户端可解锁本机数据。")
        case "diagnostics.native-failure":answer(id,error:"该操作仅供原生客户端内部调用。")
        case "window.smoke.dialog" where smokeOutput != nil:
            answer(id,["id":dialogWindows.last?.id ?? "",
                       "title":dialogHost.title,
                       "count":dialogWindows.count,
                       "contentHeight":dialogHost.contentRect(forFrameRect:dialogHost.frame).height,
                       "visible":dialogHost.isVisible,
                       "native":dialogHost !== window && web.window===dialogHost && window.contentView !== web])
        case "window.smoke.closeDialog" where smokeOutput != nil:
            dialogWindows.last?.window.performClose(nil)
            answer(id,true)
        case "window.smoke.gatewayTab" where smokeOutput != nil:
            if let index=args["index"] as? Int,(0...2).contains(index) {gatewayPanel?.selectTab(index)}
            answer(id,true)
        case "window.smoke.screenshot" where captureSmokeScreenshots && smokeOutput != nil:
            saveSmokeScreenshot(args["name"] as? String ?? "", replyID:id)
        case "window.smoke.gateway" where smokeOutput != nil:
            inspectGatewayWindow(id,args:args)
        case "window.fitDialog":
            if let active=dialogWindows.last,active.id==args["id"] as? String,
               active.id != "client-window",
               let height=args["height"] as? Double,height.isFinite {
                let current=active.window.contentRect(forFrameRect:active.window.frame)
                let screen=active.window.screen ?? window.screen
                let screenHeight=screen?.visibleFrame.height ?? 720
                let fitted=max(120,min(height,screenHeight-70))
                active.window.contentMinSize=NSSize(width:active.window.contentMinSize.width,height:fitted)
                if abs(current.height-fitted)>1 {
                    active.window.setContentSize(NSSize(width:current.width,height:fitted))
                    if let screen {
                        let original=active.window.frame
                        let constrained=active.window.constrainFrameRect(original,to:screen)
                        if constrained.origin != original.origin {active.window.setFrameOrigin(constrained.origin)}
                    }
                }
            }
            answer(id,true)
        case "window.dialogs":
            let panels=args["panels"] as? [[String:Any]] ?? []
            requestedDialogs=panels.prefix(24).compactMap { panel in
                guard let identifier=panel["id"] as? String,let title=panel["title"] as? String,
                      let width=panel["width"] as? Double,let height=panel["height"] as? Double,
                      width.isFinite,height.isFinite else{return nil}
                return DialogSpec(id:identifier,title:title,size:NSSize(width:max(300,min(width,850)),height:max(180,min(height,680))))
            }
            reconcileDialogs()
            answer(id,true)
        case "window.resize":
            resizeMainWindow(layout:args["layout"] as? String ?? "",wide:args["wide"] as? Bool ?? false)
            answer(id,true)
        case "window.drag":if let event=NSApp.currentEvent,event.type == .leftMouseDown {window.performDrag(with:event)};answer(id,true)
        case "window.minimize":window.miniaturize(nil);answer(id,true)
        case "window.maximize":window.zoom(nil);answer(id,true)
        case "window.close":answer(id,true);window.performClose(nil)
        case "window.quit":answer(id,true);quit()
        case "copy":
            NSPasteboard.general.clearContents()
            answer(id,NSPasteboard.general.setString(args["text"] as? String ?? "",forType:.string))
        case "pickFolder":let picker=NSOpenPanel();picker.title="选择要挂载到 VPS 的本机目录";picker.canChooseFiles=false;picker.canChooseDirectories=true;picker.allowsMultipleSelection=false;picker.beginSheetModal(for:dialogHost){[weak self] result in self?.answer(id,result == .OK ? picker.url?.path ?? "":NSNull())}
        case "services.open":openServices();answer(id,true)
        case "window.gateway.open":openGateway(id,fromApiAccess:args["fromApiAccess"] as? Bool == true)
        case "connect","preview.begin","connection.disconnect":
            guard !gatewayMutationPending && !gatewayOpening else{answer(id,error:"请等待当前网关操作完成。");return}
            if op == "connection.disconnect" && args["switching"] as? Bool == true {
                request(op,args){ [weak self] result in
                    if case .success = result { self?.gatewayWindow?.close() }
                    self?.answer(id,with:result)
                }
            } else {
                gatewayWindow?.close()
                send(body)
            }
        case "services.consent","services.confirm","diagnostics.consent","updates.check":serviceRequest(op,args,id:id,from:web)
        case "mount.status.open":toggleStatus();answer(id,true)
        case "open":openURL(args["url"] as? String ?? "");answer(id,true)
        default:send(body)
        }
    }
    private func reconcileDialogs() {
        guard !takingDialogSnapshot else{return}
        for (existing,spec) in zip(dialogWindows,requestedDialogs) where existing.id==spec.id {
            existing.window.title=spec.title
        }
        let current=dialogWindows.map { $0.id }
        let next=requestedDialogs.map { $0.id }
        guard current != next else{return}
        if next.starts(with:current) && dialogHost.isVisible {
            // Preserve the underlying content while the one live WebView is in the child window.
            takingDialogSnapshot=true
            let host=dialogHost
            web.takeSnapshot(with:nil){[weak self,weak host] image,_ in
                guard let self=self else{return}
                self.takingDialogSnapshot=false
                self.presentDialogs(background:host===self.dialogHost ? image : nil)
            }
        }else{
            presentDialogs(background:nil)
        }
    }
    private func presentDialogs(background:NSImage?) {
        let shared=zip(dialogWindows,requestedDialogs).prefix(while:{$0.id==$1.id}).count
        guard shared != dialogWindows.count || shared != requestedDialogs.count else{return}
        let previous=dialogHost
        let focusGateway=requestedDialogs.isEmpty && dialogWindows.last?.id=="claude-desktop-dialog" && gatewayWindow?.isVisible==true
        let previousRemains=shared==dialogWindows.count
        if previousRemains {
            // A snapshot stays only in memory and does not take focus or receive input.
            let placeholder=NSImageView()
            placeholder.image=background
            placeholder.imageScaling = .scaleAxesIndependently
            previous.contentView=placeholder
            previous.ignoresMouseEvents=true
        }else{
            previous.contentView=nil
        }
        while dialogWindows.count>shared {
            let closed=dialogWindows.removeLast().window
            dialogHost.removeChildWindow(closed)
            closed.orderOut(nil)
        }
        for spec in requestedDialogs.dropFirst(shared) {
            let parent=dialogHost
            let screen=parent.screen ?? NSScreen.main
            let visible=screen?.visibleFrame ?? NSRect(x:0,y:0,width:850,height:680)
            let size=NSSize(width:min(spec.size.width,visible.width),height:min(spec.size.height,visible.height-40))
            let panel=NSWindow(contentRect:NSRect(origin:.zero,size:size),styleMask:[.titled,.closable,.resizable],backing:.buffered,defer:false)
            panel.title=spec.title
            panel.contentMinSize=spec.id=="client-window" ? NSSize(width:min(size.width,640),height:min(size.height,420)) : NSSize(width:size.width,height:min(size.height,180))
            panel.isReleasedWhenClosed=false
            panel.delegate=self
            let frame=panel.frame
            panel.setFrameOrigin(NSPoint(x:min(max(parent.frame.midX-frame.width/2,visible.minX),visible.maxX-frame.width),
                                         y:min(max(parent.frame.midY-frame.height/2,visible.minY),visible.maxY-frame.height)))
            parent.addChildWindow(panel,ordered:.above)
            dialogWindows.append((spec.id,panel))
        }
        let active=dialogHost
        active.contentView=web
        active.ignoresMouseEvents=false
        let front=dialogWindows.last?.id ?? ""
        web.evaluateJavaScript("window.safeCodePresentNativeDialog?.("+jsString(front)+")",completionHandler:nil)
        if focusGateway { gatewayWindow?.makeKeyAndOrderFront(nil) }
        else {
            active.makeKeyAndOrderFront(nil)
            active.makeFirstResponder(web)
        }
    }
    private func installedClaudeDesktop() -> URL? {
        let bundleID="com.anthropic.claudefordesktop"
        // Ignore launch copies registered by earlier development builds.
        let registered=NSWorkspace.shared.urlForApplication(withBundleIdentifier:bundleID)
        let candidates=[URL(fileURLWithPath:"/Applications/Claude.app"),
                        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications/Claude.app"),
                        registered?.pathComponents.contains("ClaudeMenu") == true ? nil : registered]
        return candidates.compactMap({$0}).first(where:{Bundle(url:$0)?.bundleIdentifier==bundleID})
    }

    private func openClaudeDesktop(replyID id:String,restart:Bool) {
        let bundleID="com.anthropic.claudefordesktop"
        let workspace=NSWorkspace.shared
        guard let url=installedClaudeDesktop() else {
            let download=URL(string:"https://claude.com/download")!
            if workspace.open(download) {
                answer(id,["installationRequired":true,"message":"未找到 Claude Desktop，已打开官方下载页。安装后请回到 SafeCode 再次打开。"])
            } else {answer(id,error:"未找到 Claude Desktop，请在浏览器打开 https://claude.com/download")}
            return
        }

        func launch() {
            let freshLaunch = NSRunningApplication.runningApplications(withBundleIdentifier:bundleID).allSatisfy { $0.isTerminated }
            request("claudeDesktop.prepare",["syncHistory":freshLaunch],
                    deadline:(freshLaunch ? 660 : 55,"桌面启动检查或历史同步超时，请确认 SafeCode 接入状态。")){result in
                guard case .success(let value)=result,let since=value as? NSNumber else {
                    if case .failure(let error)=result {self.answer(id,error:error.localizedDescription)}
                    else {self.answer(id,error:"未能确认 SafeCode 网关状态。")}
                    return
                }
                let ready=Date(timeIntervalSince1970:since.doubleValue/1000)
                let apps=NSRunningApplication.runningApplications(withBundleIdentifier:bundleID).filter{!$0.isTerminated}
                if apps.contains(where:{($0.launchDate ?? .distantPast)<ready}) {
                    self.answer(id,error:"Claude Desktop 在本次网关启用前就已运行。请按 ⌘Q 完全退出，再点击打开以载入当前配置。")
                    return
                }
                workspace.openApplication(at:url,configuration:NSWorkspace.OpenConfiguration()){app,error in
                    DispatchQueue.main.async {
                        guard error==nil,app?.bundleIdentifier==bundleID,app?.isTerminated==false else {
                            self.answer(id,error:"已找到 Claude Desktop，但 macOS 未能启动它。请在 Finder 中检查应用是否可打开。")
                            return
                        }
                        self.answer(id,"已打开 Claude Desktop。")
                    }
                }
            }
        }
        let apps=NSRunningApplication.runningApplications(withBundleIdentifier:bundleID).filter{!$0.isTerminated}
        guard restart && !apps.isEmpty else {launch();return}
        request("claudeDesktop.prepare",deadline:(55,"检查本机网关超时，请确认 SafeCode 接入状态。")){result in
            guard case .success=result else {self.answer(id,with:result);return}
            for app in apps {_=app.terminate()}
            let deadline=Date().addingTimeInterval(15)
            @MainActor func waitForExit() {
                if apps.allSatisfy({$0.isTerminated}) {launch()}
                else if Date()>=deadline {self.answer(id,error:"请按 ⌘Q 完全退出 Claude Desktop，再点击「打开 Claude Desktop」。")}
                else {DispatchQueue.main.asyncAfter(deadline:.now()+0.25){waitForExit()}}
            }
            waitForExit()
        }
    }

    private func answer(_ id:String,with result:Result<Any,Error>) {
        switch result {
        case .success(let value):answer(id,value)
        case .failure(let error):answer(id,error:error.localizedDescription)
        }
    }
    private func reportNativeFailure(_ operation:NativeDiagnosticOperation,cancelled:Bool=false,completion:@escaping(String?)->Void) {
        guard !isolated else{completion(nil);return}
        request("diagnostics.native-failure",["operation":operation.rawValue,"cancelled":cancelled]){ result in
            if case .success(let value)=result {completion(value as? String)}else{completion(nil)}
        }
    }
    private func withUnlockedSecrets(replyID:String,diagnostic: NativeDiagnosticOperation,perform: @escaping (@escaping (Result<Any,Error>)->Void)->Void) {
        withUnlockedSecrets(diagnostic:diagnostic,reply:{ [weak self] in self?.answer(replyID,with:$0) },perform:perform)
    }
    private func withUnlockedSecrets(diagnostic: NativeDiagnosticOperation,reply:@escaping (Result<Any,Error>)->Void,perform: @escaping (@escaping (Result<Any,Error>)->Void)->Void) {
        guard !isolated else {reply(.failure(AppError.message("隔离预览不会访问钥匙串。")));return}
        let replyToUnlockFailure: (Error)->Void = { [weak self] error in
            guard let self=self else{return}
            let cancelled: Bool
            if case .keychainCancelled = error as? AppError {cancelled=true}else{cancelled=false}
            self.reportNativeFailure(diagnostic,cancelled:cancelled){ issue in
                reply(.failure(AppError.message(error.localizedDescription+(issue.map{"\n问题编号："+$0} ?? ""))))
            }
        }
        if encryptionKey != nil {perform(reply);return}
        guard !unlockingSecrets else {reply(.failure(AppError.message("正在等待钥匙串授权。")));return}
        do {
            unlockingSecrets=true
            let key=try keychainSecret(allowPrompt:true,allowCreate:!hasEncryptedData)
            request("secrets.initialize",["key":key.base64EncodedString()]){[weak self] result in
                guard let self=self else{return}
                self.unlockingSecrets=false
                switch result {
                case .success:self.encryptionKey=key;perform(reply)
                case .failure(let error):replyToUnlockFailure(error)
                }
            }
        }catch{
            unlockingSecrets=false
            replyToUnlockFailure(error)
        }
    }
    private func serviceRequest(_ op:String,_ args:[String:Any],id:String,from view:WKWebView) {
        request(op,args){[weak self,weak view] result in
            guard let self=self,let view=view else{return}
            switch result {
            case .success(let value):
                let other=view===self.web ? self.servicesWeb : self.web
                if ["services.consent","services.confirm","diagnostics.consent"].contains(op) {
                    other?.evaluateJavaScript("window.safeCodeApplyPreferences?.("+json(value)+")",completionHandler:nil)
                } else if op=="updates.check" && view===self.servicesWeb {
                    other?.evaluateJavaScript("window.safeCodeShowUpdateNotice?.("+json(value)+")",completionHandler:nil)
                }
                self.answer(id,value,in:view)
            case .failure(let error):
                self.answer(id,error:error.localizedDescription,in:view)
            }
        }
    }
    private func openGateway(_ id:String,fromApiAccess:Bool) {
        if gatewayWindow != nil && gatewayFromKey != fromApiAccess {
            answer(id,error:"请先关闭已打开的网关管理窗口，再从当前入口打开。");return
        }
        if !fromApiAccess,let panel=gatewayWindow {panel.makeKeyAndOrderFront(nil);answer(id,true);return}
        guard !gatewayOpening else{answer(id,error:"网关管理正在打开，请稍候。");return}
        if smokeOutput != nil {
            if let panel=gatewayWindow {panel.makeKeyAndOrderFront(nil)}
            else {presentGateway(context:nil)}
            answer(id,true);return
        }
        gatewayOpening=true
        request("safeCodeApi.context",["fromApiAccess":fromApiAccess,"previous":gatewayContext ?? ""],deadline:(33,"打开网关管理超时。")){[weak self] result in
            guard let self=self else{return}
            self.gatewayOpening=false
            switch result {
            case .success(let value):
                guard let context=value as? String else{self.answer(id,error:"无法绑定当前 SSH 会话。");return}
                self.gatewayFromKey=fromApiAccess
                if let panel=self.gatewayWindow {
                    self.gatewayContext=context
                    panel.makeKeyAndOrderFront(nil)
                } else {self.presentGateway(context:context)}
                self.answer(id,true)
            case .failure(let error):self.answer(id,error:error.localizedDescription)
            }
        }
    }
    private func presentGateway(context:String?) {
        let visible=dialogHost.screen?.visibleFrame ?? NSScreen.main?.visibleFrame ?? NSRect(x:0,y:0,width:1100,height:730)
        let width=min(1180,visible.width-24)
        let size=NSSize(width:width,height:min(730,visible.height-36,width * 0.72))
        let panel=NSWindow(contentRect:NSRect(origin:.zero,size:size),styleMask:[.titled,.closable,.miniaturizable,.resizable],backing:.buffered,defer:false)
        panel.title="Safe Code API · 网关管理"
        panel.contentMinSize=NSSize(width:min(805,size.width),height:min(560,size.height))
        panel.isReleasedWhenClosed=false
        panel.delegate=self
        let content=GatewayPanel(openDirectory:{[weak self] in self?.showGatewayDirectory()}) { [weak self] action,args,reply in
            guard let self else {return}
            self.manageGateway(action,args,reply:reply)
        }
        panel.contentViewController=content
        panel.setContentSize(size)
        gatewayContext=context
        gatewayPanel=content
        gatewayWindow=panel
        panel.setFrameOrigin(NSPoint(x:visible.midX-panel.frame.width/2,y:visible.midY-panel.frame.height/2))
        panel.makeKeyAndOrderFront(nil)
        panel.makeFirstResponder(nil)
        content.start()
    }
    private func isGatewayPage(_ url:URL) -> Bool {
        guard url.isFileURL,url.standardizedFileURL.path==gatewayPage.standardizedFileURL.path,url.query==nil else{return false}
        guard let fragment=url.fragment else{return true}
        return fragment.isEmpty || fragment=="directory" || fragment=="gateways" || fragment.range(of:"^gateway=[a-f0-9]{32}$",options:.regularExpression) != nil
    }
    private func showGatewayDirectory() {
        guard let panel=gatewayWindow,!gatewayMutationPending else{return}
        let view=WKWebView(frame:.zero,configuration:configuration())
        view.navigationDelegate=self
        gatewayPanel?.stop()
        gatewayPanel=nil
        gatewayWeb=view
        panel.contentViewController=nil
        panel.contentView=view
        var address=URLComponents(url:gatewayPage,resolvingAgainstBaseURL:true)!
        address.fragment="directory"
        view.loadFileURL(address.url!,allowingReadAccessTo:gatewayPage.deletingLastPathComponent())
    }
    private func manageGateway(_ action:String,_ args:[String:Any],reply:@escaping GatewayPanel.Reply) {
        if smokeOutput != nil {
            switch action {
            case "multi.list":
                let child = ["id":String(repeating:"b",count:32),"name":"子网关","scope":"manage","address":"192.0.2.2"]
                reply(.success(["value":["self":["id":String(repeating:"a",count:32),"address":"192.0.2.1"],"children":[child]]]))
            case "list":
                let remote = args["gateway_target"] as? String == String(repeating:"b",count:32)
                let key: [String: Any] = ["id":String(repeating:"a",count:64),"note":remote ? "子网关工作站" : "工作笔记本","enabled":true,"rpm":0,
                    "requests":42,"tokens":243810,"cost_nanos":104_300_000,"last_used":1795225500]
                let event: [String: Any] = ["key_id":key["id"] ?? "", "model":"claude-example", "at":1795225500,
                    "outcome":"success", "status":200, "wait_ms":82, "duration_ms":1600, "tokens":18]
                let model: [String: Any] = ["model":"claude-example", "requests":42, "failures":2, "tokens":243810, "cost_nanos":104_300_000]
                var fixture: [String: Any] = ["gatewayRevision":27,"gatewayUpdateAvailable":true,"keys":[key],"key_policy_supported":true,"active_count":0,"waiting":0,"concurrency":0,"concurrency_text":"0",
                    "billing":["cost_nanos":104_300_000],"origin":"https://gateway.example.test","recent":[event],"models":[model]]
                if let period=args["analytics"] as? String {
                    let step=["1h":300,"24h":3600,"7d":86400][period] ?? 300
                    let count=["1h":12,"24h":24,"7d":7][period] ?? 12
                    let timeline=(0..<count).map { index in
                        ["bucket":index,"requests":(index*3+1)%7,"tokens":(index*1783+1500)%9200,
                         "failed":index==3 ? 2:0,"limited":index==5 ? 1:0]
                    }
                    let measure: [String: Any] = ["samples":42,"average_ms":1600,"p95_ms":2250,"histogram":[0,0,3,37,2,0,0]]
                    fixture["analytics"]=["period":period,"count":count,"step":step,"start":1795225500-count*step,"timeline":timeline,
                        "latency":["duration_ms":measure,"wait_ms":measure],"latency_limits":[250,500,1000,2500,5000,10000],
                        "outcomes":[["outcome":"success","status":200,"requests":39],["outcome":"failed","status":502,"requests":2],
                                    ["outcome":"limited","status":429,"requests":1]]]
                }
                reply(.success(fixture))
            case "refresh_subscription": reply(.success(["state":"available","windows":["five_hour":["used":20],"seven_day":["used":36]]]))
            default: reply(.failure(AppError.message("未提供该预览操作。")))
            }
            return
        }
        guard let context=gatewayContext else{reply(.failure(AppError.message("SSH 会话已变更，请重新打开网关管理。")));return}
        guard !gatewayMutationPending else{reply(.failure(AppError.message("请等待当前网关操作完成。")));return}
        let modifies=["issue","update","unbind","revoke","delete","set_port","set_origin","set_concurrency","set_prompt_review","set_key_queue","refresh_ticket","multi.create","multi.claim","multi.remove"].contains(action)
        if modifies {gatewayMutationPending=true}
        var options=args
        options["action"]=action
        options["context"]=context
        request("safeCodeApi.manage",options){[weak self] result in
            if modifies {self?.gatewayMutationPending=false}
            reply(result)
        }
    }
    private func inspectGatewayWindow(_ id:String,args:[String:Any]) {
        guard let panel=gatewayWindow else{answer(id,["visible":false]);return}
        if args["close"] as? Bool == true {panel.performClose(nil);answer(id,gatewayWindow==nil);return}
        if args["directory"] as? Bool == true {showGatewayDirectory();answer(id,true);return}
        if args["bindingChoices"] as? Bool == true, let view=gatewayWeb {
            let check = "document.querySelector('dialog.mg-dialog[open] [data-step=home]:not([hidden])')?.querySelectorAll('[data-next]').length === 2"
            view.evaluateJavaScript(check) { [weak self] value,_ in self?.answer(id,value as? Bool ?? false) }
            return
        }
        if let target = args["switchTarget"] as? String, let view = gatewayWeb, smokeOutput != nil {
            let script = """
            if (!document.querySelector('dialog.mg-dialog[open]')) document.querySelector('.mg-gear').click();
            const selector = [...document.querySelectorAll('.mg-list input')].find(item => item.value === target);
            if (!selector || selector.disabled) throw new Error('请检查目标网关是否已授权。');
            const initial = performance.timeOrigin;
            const start = performance.now();
            selector.click();
            while (performance.now() - start < 8000) {
              await new Promise(resolve => setTimeout(resolve, 25));
              if (document.querySelector('#key-rows tr')?.textContent.includes(expected)) {
                return {sameDocument: performance.timeOrigin === initial, selected: document.querySelector('.mg-list input:checked')?.value, milliseconds: Math.round(performance.now()-start)};
              }
            }
            throw new Error('网关切换后未收到所选目标的数据。');
            """
            let child = target == "child"
            let selected = child ? String(repeating:"b",count:32) : "local"
            view.callAsyncJavaScript(script, arguments:["target":selected,"expected":child ? "子网关工作站" : "工作笔记本"], in:nil, in:.page) { [weak self] result in
                switch result {
                case .success(let value): self?.answer(id, value)
                case .failure(let error): self?.answer(id, error:error.localizedDescription)
                }
            }
            return
        }
        guard let content=gatewayPanel else{answer(id,["visible":panel.isVisible]);return}
        if args["createKey"] as? Bool == true {content.createKey()}
        if args["cancelKey"] as? Bool == true,let sheet=panel.attachedSheet {panel.endSheet(sheet,returnCode:.alertSecondButtonReturn)}
        let previous=dialogHost.frame
        let gatewayOrigin=panel.frame.origin
        if let width=args["width"] as? CGFloat {
            panel.setContentSize(NSSize(width:width,height:panel.contentRect(forFrameRect:panel.frame).height))
        }
        panel.contentView?.layoutSubtreeIfNeeded()
        let contentSize=panel.contentRect(forFrameRect:panel.frame).size
        let workArea=dialogHost.screen?.visibleFrame.size ?? contentSize
        if args["move"] as? Bool == true {panel.setFrameOrigin(NSPoint(x:panel.frame.minX+20,y:panel.frame.minY))}
        answer(id,["visible":panel.isVisible,"ready":content.ready,"keyEditor":panel.attachedSheet != nil,
                   "width":contentSize.width,"height":contentSize.height,"workWidth":workArea.width,"workHeight":workArea.height,
                   "metricColumns":content.metricColumnOrigins,
                   "native":panel.styleMask.contains(.titled)&&panel.isMovable&&panel.contentViewController===content,
                   "landscape":panel.frame.width>panel.frame.height,"moved":panel.frame.origin != gatewayOrigin,
                   "parentUnmoved":dialogHost.frame==previous])
    }
    @objc private func openServices() {
        if let servicesWindow {
            servicesWindow.makeKeyAndOrderFront(nil)
            servicesWeb?.evaluateJavaScript("window.safeCodeRefreshPreferences?.()",completionHandler:nil)
            return
        }
        let screenArea=(window.screen ?? NSScreen.main)?.visibleFrame.size ?? NSSize(width:480,height:740)
        let panel=NSWindow(contentRect:NSRect(x:0,y:0,width:480,height:min(740,screenArea.height-60)),styleMask:[.titled,.closable,.miniaturizable,.resizable],backing:.buffered,defer:false)
        panel.title="更新与反馈"
        panel.contentMinSize=NSSize(width:400,height:min(480,screenArea.height-60))
        panel.isReleasedWhenClosed=false
        panel.delegate=self
        let view=WKWebView(frame:.zero,configuration:configuration(services:true))
        view.navigationDelegate=self
        view.uiDelegate=self
        panel.contentView=view
        servicesWeb=view
        servicesWindow=panel
        view.loadFileURL(index,allowingReadAccessTo:resources.appendingPathComponent("Web",isDirectory:true))
        panel.center()
        panel.makeKeyAndOrderFront(nil)
    }
    private func openURL(_ raw:String) {
        guard let url=URL(string:raw),url.scheme=="https" || (url.scheme=="http" && ["127.0.0.1","localhost","[::1]","::1"].contains(url.host ?? "")) else{return}
        if url.host?.lowercased()=="claude.ai" && url.path.hasPrefix("/settings/usage"){return}
        NSWorkspace.shared.open(url)
    }
    private func openFile(_ path:String) {
        let url=URL(fileURLWithPath:path).standardizedFileURL
        let root=directory.standardizedFileURL.path+"/"
        guard url.path.hasPrefix(root),url.pathExtension.lowercased()=="dmg",FileManager.default.fileExists(atPath:url.path) else{
            fail("拒绝打开非客户端生成的文件。");return
        }
        NSWorkspace.shared.open(url)
    }
    private func openRemoteDesktop(replyID:String) {
        let workspace=NSWorkspace.shared
        let identifier="com.microsoft.rdc.macos"
        let candidates=[
            workspace.urlForApplication(withBundleIdentifier:identifier),
            URL(fileURLWithPath:"/Applications/Windows App.app"),
            FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications/Windows App.app")
        ].compactMap{$0}
        guard smokeOutput == nil, let client=candidates.first(where:{
            guard let bundle=Bundle(url:$0) else{return false}
            return bundle.bundleIdentifier==identifier && bundle.infoDictionary?["CFBundleName"] as? String=="Windows App"
        }) else {
            answer(replyID,["installationRequired":true,"installationURL":"https://apps.apple.com/cn/app/windows-app/id1295203466?mt=12"]);return
        }
        request("desktop"){[weak self] result in
            guard let self else{return}
            switch result {
            case .failure:
                self.answer(replyID,with:result)
            case .success(let value):
                guard let path=value as? String else{self.answer(replyID,error:"未能生成远程桌面配置。");return}
                let document=URL(fileURLWithPath:path).resolvingSymlinksInPath()
                let folder=self.directory.appendingPathComponent("Desktops").resolvingSymlinksInPath()
                guard document.deletingLastPathComponent().path==folder.path,document.pathExtension=="rdp",
                      FileManager.default.fileExists(atPath:document.path) else{
                    self.answer(replyID,error:"拒绝打开非客户端生成的远程桌面配置。");return
                }
                workspace.open([document],withApplicationAt:client,configuration:NSWorkspace.OpenConfiguration()){[weak self] _,error in
                    DispatchQueue.main.async {
                        guard let self else{return}
                        if error==nil {self.answer(replyID,true);return}
                        self.reportNativeFailure(.desktopLaunch){issue in
                            self.answer(replyID,error:"无法打开 Windows App。"+(issue.map{"\n问题编号："+$0} ?? ""))
                        }
                    }
                }
            }
        }
    }
    func windowShouldClose(_ sender:NSWindow) -> Bool {
        if sender===servicesWindow {sender.orderOut(nil);return false}
        if sender===gatewayWindow {return !gatewayMutationPending}
        if let active=dialogWindows.last {
            if sender===active.window {
                web.evaluateJavaScript("window.safeCodeCloseNativeDialog?.("+jsString(active.id)+")",completionHandler:nil)
            }else{active.window.makeKeyAndOrderFront(nil)}
            return false
        }
        guard sender === window else { return true }
        window.orderOut(nil)
        if !isolated {
            notifications.post(id:"main-window-hidden", title:"Safe Code 已转入后台",
                               body:"点击菜单栏中的 Safe Code 图标，可查看状态或打开主界面。")
        }
        return false
    }
    func windowWillClose(_ notification:Notification) {
        guard let panel=notification.object as? NSWindow,panel===gatewayWindow else{return}
        gatewayPanel?.stop()
        gatewayPanel=nil
        gatewayWeb?.configuration.userContentController.removeScriptMessageHandler(forName:"native")
        gatewayWeb=nil
        gatewayWindow=nil
        gatewayContext=nil
    }
    func applicationShouldHandleReopen(_ sender:NSApplication,hasVisibleWindows flag:Bool)->Bool{showMain();return true}
    func applicationShouldTerminate(_ sender:NSApplication)->NSApplication.TerminateReply {
        if quitting{return .terminateNow};quit();return .terminateCancel
    }
    @objc private func closeKeyWindow(){NSApp.keyWindow?.performClose(nil)}
    @objc private func showMain(){popover.performClose(nil);window.orderFront(nil);dialogHost.makeKeyAndOrderFront(nil);NSApp.activate(ignoringOtherApps:true)}
    @objc private func toggleStatus(){
        guard let button=statusItem.button else{return}
        if popover.isShown { popover.performClose(nil) }
        else {
            popover.show(relativeTo:button.bounds,of:button,preferredEdge:.minY)
            renderTray(opened:true)
        }
    }
    @objc private func reconnect(){request("mount.reconnect"){[weak self] result in if case .failure(let error)=result{self?.fail(error.localizedDescription)}}}
    @objc private func about(){NSApp.orderFrontStandardAboutPanel(options:[.applicationName:"Safe Code",.applicationVersion:safeCodeVersion,.credits:NSAttributedString(string:"macOS 客户端 · SSH、部署与目录挂载\n第三方适配器保持关闭")])}
    @objc private func quit(){
        guard !quitting && !shutdownPending else{return}
        if gatewayMutationPending {gatewayWindow?.makeKeyAndOrderFront(nil);return}
        shutdownPending = true
        request("app.shutdown"){[weak self] result in guard let self=self else{return};self.shutdownPending=false;switch result{case .success:self.quitting=true;self.stdin?.closeFile();self.backend?.terminate();NSApp.terminate(nil);case .failure(let error):self.showMain();self.fail("尚未安全退出："+userErrorText(error.localizedDescription))}}
    }
    private func updateStatus(_ message:[String:Any]) {
        let mount=message["mount"] as? [String:Any] ?? [:]
        let host=message["host"] as? [String:Any] ?? [:]
        let apiMode=message["apiMode"] as? Bool ?? false
        trayState=["mount":mount,"host":["enabled":host["enabled"] as? Bool ?? false],
                  "running":message["desktopKeyRunning"] as? Bool ?? false,"apiMode":apiMode,"connection":message["connection"] ?? NSNull(),
                  "startedAt":message["startedAt"] ?? NSNull(),"exiting":shutdownPending]
        statusItem.button?.toolTip=apiMode ? "Safe Code · API Key 接入":"Safe Code · "+(mount["message"] as? String ?? "未挂载目录")
        renderTray()
        web.evaluateJavaScript("window.safeCodeMountStatus?.("+json(mount)+")",completionHandler:nil)
    }
    private func fail(_ message:String){if let smoke=smokeOutput {try? Data(json(["success":false,"error":message]).utf8).write(to:smoke);return};let alert=NSAlert();alert.messageText="Safe Code";alert.informativeText=userErrorText(message);alert.alertStyle = .warning;alert.runModal()}
    func webView(_ webView:WKWebView,decidePolicyFor action:WKNavigationAction,decisionHandler:@escaping(WKNavigationActionPolicy)->Void) {
        guard let url=action.request.url else{decisionHandler(.cancel);return}
        if webView===gatewayWeb {decisionHandler(isGatewayPage(url) ? .allow:.cancel);return}
        if webView === trayWeb {
            decisionHandler(url.standardizedFileURL == trayPage.standardizedFileURL ? .allow:.cancel)
            return
        }
        if isAppPage(url) {
            decisionHandler(.allow)
        } else {
            decisionHandler(.cancel)
            if action.navigationType == .linkActivated { openURL(url.absoluteString) }
        }
    }
    func webView(_ webView:WKWebView,createWebViewWith configuration:WKWebViewConfiguration,for navigationAction:WKNavigationAction,windowFeatures:WKWindowFeatures)->WKWebView?{if let url=navigationAction.request.url{openURL(url.absoluteString)};return nil}
    func webView(_ webView:WKWebView,didStartProvisionalNavigation navigation:WKNavigation!) {
        if webView===web {
            requestedDialogs=[]
            reconcileDialogs()
        }
    }
    func webView(_ webView:WKWebView,didFinish navigation:WKNavigation!) {
        if webView===web { presentWebsiteTrial() }
        guard webView===web,smokeOutput != nil,!didRunSmoke else{return};didRunSmoke=true
        DispatchQueue.main.asyncAfter(deadline:.now()+0.5){[weak self] in self?.runSmoke()}
    }
    private func saveSmokeScreenshot(_ name: String, replyID: String) {
        let views=["notice","login","api-language","api-usage","connecting","server-switch","deployment","maintenance","homepage","desktop-access","gateway","gateway-analysis","gateway-requests","gateway-binding","gateway-child","status","status-key"]
        guard let output=smokeOutput, views.contains(name) ||
            (name.hasPrefix("dialog-") && name.count <= 48 && name.utf8.allSatisfy { $0 == 45 || (97...122).contains($0) }) else {
            answer(replyID,error:"Invalid smoke screenshot name");return
        }
        let target=output.deletingLastPathComponent().appendingPathComponent(name+".png")
        let save: (NSBitmapImageRep?) -> Void = { [weak self] bitmap in
            guard let self,let data=bitmap?.representation(using:.png,properties:[:]) else {
                self?.answer(replyID,error:"No screenshot pixels");return
            }
            do {try data.write(to:target);self.answer(replyID,true)}
            catch {self.answer(replyID,error:error.localizedDescription)}
        }
        if ["gateway-binding","gateway-child"].contains(name), let view=gatewayWeb {
            view.takeSnapshot(with:nil) { image,_ in
                save(image?.tiffRepresentation.flatMap(NSBitmapImageRep.init(data:)))
            }
        } else if name.hasPrefix("status") {
            if !popover.isShown { toggleStatus() }
            capturingTray = true
            let fixture=output.deletingLastPathComponent().appendingPathComponent(name+".json")
            let sample=(try? Data(contentsOf:fixture)).flatMap { try? JSONSerialization.jsonObject(with:$0) } as? [String:Any]
            let script = """
                window.trayStatus(\(json(sample?["state"] ?? trayState)),true);
                if(apiMode){
                    window.trayKeys(generation,\(json(sample?["keys"] ?? [])));
                    \(json(sample?["balances"] ?? [])).forEach((b,i)=>window.trayBalance(generation,i,b));
                }
                """
            trayWeb.evaluateJavaScript(script){[weak self] _,err in
                guard let self else {return}
                if let err {self.capturingTray=false;self.answer(replyID,error:err.localizedDescription);return}
                DispatchQueue.main.asyncAfter(deadline:.now()+0.15) {
                    self.trayWeb.takeSnapshot(with:nil){image,_ in
                        self.popover.performClose(nil)
                        self.capturingTray=false
                        save(image?.tiffRepresentation.flatMap(NSBitmapImageRep.init(data:)))
                    }
                }
            }
        } else if name.hasPrefix("gateway"),let window=gatewayWindow,let content=window.contentView {
            content.layoutSubtreeIfNeeded()
            let bitmap=content.bitmapImageRepForCachingDisplay(in:content.bounds)
            if let bitmap {content.cacheDisplay(in:content.bounds,to:bitmap)}
            save(bitmap)
        } else {
            web.takeSnapshot(with:nil) { image,_ in
                save(image?.tiffRepresentation.flatMap(NSBitmapImageRep.init(data:)))
            }
        }
    }
    private func runSmoke() {
        let languageProfile=directory.appendingPathComponent("Claude-3p",isDirectory:true)
        let languageConfig=languageProfile.appendingPathComponent("config.json")
        let seedLanguage = !FileManager.default.fileExists(atPath:languageConfig.path)
        if seedLanguage {
            do {
                try FileManager.default.createDirectory(at:languageProfile,withIntermediateDirectories:true)
                try Data(#"{"locale":"fr-FR","smoke":true}"#.utf8).write(to:languageConfig,options:.withoutOverwriting)
            } catch {fail(error.localizedDescription);quit();return}
        }
        window.performClose(nil)
        guard !window.isVisible, !shutdownPending, backend?.isRunning == true, let button = statusItem.button else {
            fail("关闭主窗口后未保留菜单栏或后台核心。"); quit(); return
        }
        button.performClick(nil)
        guard popover.isShown else { fail("菜单栏面板未打开。"); quit(); return }
        showMain()
        guard window.isVisible else { fail("未能从菜单栏恢复主窗口。"); quit(); return }
        let script="""
        if(!window.safeCodeNativeReady)throw Error('Native bridge did not load');
        const rpc=(op,args={})=>new Promise((resolve,reject)=>{const id=crypto.randomUUID();const original=window.safeCodeNativeResponse;window.safeCodeNativeResponse=m=>{if(m.id===id){window.safeCodeNativeResponse=original;m.error?reject(Error(m.error)):resolve(m.result)}else original(m)};chrome.webview.postMessage({id,op,args})});
        const title=document.querySelector('.window>.titlebar');
        if(getComputedStyle(title).display!=='none')throw Error('Duplicate macOS title shown');
        if(await rpc('login.restoreAvailable')||await rpc('login.restoreSaved'))throw Error('Isolated preview accessed saved login');
        const prefs=await rpc('services.preferences');
        if(prefs.enabled||prefs.diagnosticsEnabled||prefs.serviceAvailable)throw Error('Unexpected first-run preferences');
        if(capture)await rpc('window.smoke.screenshot',{name:'notice'});
        document.querySelector('#notice-screen [data-open-services]').click();
        if(document.querySelector('#services-dialog').open)throw Error('Services opened inside main window');
        const mount=await rpc('mount.status');if(mount.count!==0)throw Error('Unexpected mount');
        const bridge=await rpc('bridge.status');if(bridge.running)throw Error('Adapter unexpectedly running');
        let denied=false;try{await rpc('inspect')}catch{denied=true}if(!denied)throw Error('Unauthenticated operation allowed');
        await rpc('window.resize',{wide:true});
        const waitFor=async (predicate, label)=>{for(let i=0;i<100;i++){if(await predicate())return;await new Promise(resolve=>setTimeout(resolve,40));}throw Error('Native dialog did not reach the expected state: '+label);};
        const waitPanel=async(id,count)=>waitFor(async()=>{
          const state=await rpc('window.smoke.dialog');
          return state.id===id&&state.count===count&&state.native===(count>0)&&state.visible &&
            (!id||document.querySelector('#'+id).classList.contains('native-dialog-front'));
        },id||'main window');
        // Exercise the installed main WebView with deterministic balance responses in the isolated smoke session.
        const send=chrome.webview.postMessage, byId=id=>document.getElementById(id);
        const fits=(width,height)=>Math.abs(innerWidth-Math.min(width,screenContentWidth))<=1
          && Math.abs(innerHeight-Math.min(height,screenContentHeight))<=1;
        let sampleInput=10, hiddenAt=null;
        chrome.webview.postMessage=message=>{
          let result;
          if(message.op==='desktopKey.status')result={running:true,configured:true,gatewayConnected:true};
          else if(message.op==='desktopKey.dashboardBalance'){
            const rows=Array.from({length:20},(_,i)=>({model:'safecode-codex-gpt-example-'+(i+1),
              input:i?0:sampleInput,output:0,cacheRead:0,cacheWrite:0,costNanos:i?0:sampleInput*1000000,unpricedTokens:0}));
            result={snapshotId:'example-view',usedNanos:rows[0].costNanos,remainingNanos:1000000000-rows[0].costNanos,
                    models:hiddenAt===sampleInput?[]:rows};
          }else if(message.op==='desktopKey.clearUsageRows'&&message.args.snapshotId==='example-view'){
            hiddenAt=sampleInput;result=true;
          }else return send(message);
          queueMicrotask(()=>window.safeCodeNativeResponse({id:message.id,result}));
        };
        try{
          showScreen('login');byId('desktop-key-login').click();
          await waitPanel('desktop-key-dialog',1);
          await waitFor(()=>!byId('desktop-key-open').hidden,'active key');
          byId('desktop-key-close').click();await waitPanel('',0);
          byId('desktop-key-login').click();
          await waitFor(()=>!byId('api-usage-clear').disabled,'model list');
          await waitFor(()=>fits(720,740),'API window size');
          const list=byId('api-usage-content'),rect=()=>list.getBoundingClientRect();
          if(innerHeight>=739&&list.querySelector('tbody tr:nth-child(9)').getBoundingClientRect().bottom>rect().bottom)
            throw Error('Default API window shows too few models');
          if(capture)await rpc('window.smoke.screenshot',{name:'api-usage'});
          list.scrollTop=list.scrollHeight;
          if(list.querySelector('tbody tr:last-child').getBoundingClientRect().bottom>rect().bottom+1 ||
             document.querySelector('.api-actions').getBoundingClientRect().bottom>innerHeight)
            throw Error('Last model or API footer clipped');
          const spend=byId('api-spend').textContent, balance=byId('api-balance').textContent;
          byId('api-usage-clear').click();
          await waitFor(()=>byId('api-model-table').hidden && !byId('api-usage-refresh').disabled,'cleared model list');
          if(byId('api-spend').textContent!==spend||byId('api-balance').textContent!==balance)throw Error('Clearing the list changed a total');
          byId('api-usage-refresh').click();
          await waitFor(()=>!byId('api-usage-refresh').disabled,'unchanged usage');
          if(!byId('api-model-table').hidden)throw Error('Unchanged model returned after refresh');
          sampleInput=17;byId('api-usage-refresh').click();
          await waitFor(()=>byId('api-models').querySelector('td')?.textContent==='17','cumulative model usage');
          if(byId('api-models').querySelector('td:last-child')?.textContent!=='$0.017')throw Error('Cumulative model fee missing');
          // Restore the disconnected fixture used by the subsequent native dialog checks.
          chrome.webview.postMessage=send;byId('api-manage-key').click();await waitPanel('desktop-key-dialog',1);
          await waitFor(()=>byId('desktop-key-open').hidden,'disconnected key');byId('desktop-key-close').click();await waitPanel('',0);
        }finally{chrome.webview.postMessage=send;}
        showScreen('api');
        await waitFor(()=>fits(720,740),'API window size');
        const language=document.querySelector('#api-client-language');
        if(!language.previousElementSibling.matches('[data-open-services]')||!language.getClientRects().length)
          throw Error('Missing language action beside updates');
        if(capture)await rpc('window.smoke.screenshot',{name:'api-language'});
        const scope=await rpc('claudeDesktop.language',{action:'status'});
        const languageDialog=async()=>{
          language.click();await waitPanel('app-message-dialog',1);
          if(document.querySelector('#app-message-title').textContent!=='客户端汉化')throw Error('Wrong language dialog');
        };
        await languageDialog();
        if(capture)await rpc('window.smoke.screenshot',{name:'dialog-client-language'});
        await rpc('window.smoke.closeDialog');await waitPanel('',0);
        if((await rpc('claudeDesktop.language',{action:'status'})).managed!==scope.managed)
          throw Error('Closing the language dialog changed the profile');
        if(!scope.nativeAvailable&&!scope.catalogAvailable&&!scope.managed){
          await waitFor(()=>!language.disabled,'language button');
          await languageDialog();
          if(!document.querySelector('#app-message-body').textContent.includes(scope.unavailableReason) ||
             !document.querySelector('#app-message-cancel').hidden)
            throw Error('Unsupported locale presented an installation action');
          await rpc('window.smoke.closeDialog');await waitPanel('',0);
        }
        const testLanguage=seedLanguage&&scope.nativeAvailable&&!scope.managed;
        if(testLanguage){
          for(const [button,success,managed] of [['启用简体中文','已选择',true],['恢复原语言','已撤销',false]]){
            await waitFor(()=>!language.disabled,'language button');
            await languageDialog();
            const confirm=document.querySelector('#app-message-confirm');
            if(confirm.textContent!==button)throw Error('Incorrect language confirmation');
            if(capture&&!managed)await rpc('window.smoke.screenshot',{name:'dialog-client-language-restore'});
            confirm.click();
            await waitFor(()=>document.querySelector('#app-message-body').textContent.includes(success),'language result');
            confirm.click();await waitPanel('',0);
            const current=await rpc('claudeDesktop.language',{action:'status'});
            if(current.managed!==managed||current.nativeSelected!==managed)throw Error('Language state was not applied');
          }
        }
        showScreen('login');
        await waitFor(()=>innerWidth===360,'login window width');
        const homeLinks=[...document.querySelectorAll('#login-screen .resource-link')];
        if(homeLinks.length!==3||homeLinks.some(a=>!a.href||a.getBoundingClientRect().height<24||a.getBoundingClientRect().right>innerWidth))throw Error('Login resource links missing or clipped');
        if(capture)await rpc('window.smoke.screenshot',{name:'login'});
        document.querySelector('#desktop-key-login').click();
        await waitPanel('desktop-key-dialog',1);
        const keyPanel=await rpc('window.smoke.dialog');
        if(keyPanel.title!=='Safe Code API · Key 接入')throw Error('Incorrect API Key window title');
        const keyDialog=document.querySelector('#desktop-key-dialog');
        if(getComputedStyle(keyDialog.querySelector('.titlebar')).display!=='none')throw Error('Duplicate dialog title shown');
        await waitFor(async()=>{
          const state=await rpc('window.smoke.dialog');
          const form=document.querySelector('#desktop-key-form');
          return Math.abs(state.contentHeight-Math.max(120,Math.ceil(form.getBoundingClientRect().height)))<=1;
        },'API Key window content height');
        if(capture)await rpc('window.smoke.screenshot',{name:'dialog-desktop-key'});
        const keyField=document.querySelector('#desktop-key-input');
        keyField.value='fixture';
        const confirmation=showAppMessage('离线确认测试',{cancel:'取消'});
        await waitPanel('app-message-dialog',2);
        if(capture)await rpc('window.smoke.screenshot',{name:'dialog-app-message'});
        const message=document.querySelector('#app-message-dialog');
        message.addEventListener('cancel',event=>event.preventDefault(),{once:true});
        await rpc('window.smoke.closeDialog');
        if(!message.open)throw Error('Native close ignored cancellation guard');
        await rpc('window.smoke.closeDialog');
        if(await confirmation)throw Error('Native close confirmed instead of cancelling');
        await waitPanel('desktop-key-dialog',1);
        if(keyField.value!=='fixture')throw Error('Parent form state was lost');
        keyField.value='';
        await rpc('window.smoke.closeDialog');
        await waitPanel('',0);

        document.querySelector('#desktop-card').click();
        await waitPanel('app-message-dialog',1);
        const windowsAppStoreLink=document.querySelector('#app-message-body a');
        if(windowsAppStoreLink?.getAttribute('href')!=='https://apps.apple.com/cn/app/windows-app/id1295203466?mt=12'||
           !windowsAppStoreLink.getClientRects().length)throw Error('Missing Windows App installation link');
        if(capture)await rpc('window.smoke.screenshot',{name:'dialog-windows-app-install'});
        await rpc('window.smoke.closeDialog');
        await waitPanel('',0);

        // Guides and services already have dedicated windows. Exercise all remaining dialog layouts.
        const all=[...document.querySelectorAll('dialog')].filter(d=>!['services-dialog','desktop-key-dialog','app-message-dialog','desktop-credentials-dialog'].includes(d.id));
        for(const dialog of all){
          dialog.showModal();
          await waitPanel(dialog.id,1);
          const state=await rpc('window.smoke.dialog');
          if(state.title!==dialog.querySelector('.titlebar .app-name').textContent.trim()&&state.title!=='Safe Code')throw Error('Wrong title: '+dialog.id);
          if(capture)await rpc('window.smoke.screenshot',{name:'dialog-'+dialog.id});
          await rpc('window.smoke.closeDialog');
          await waitPanel('',0);
        }
        if(capture) {
          setWorkspacePhase('connecting');showScreen('workspace');
          await waitFor(()=>innerWidth===535 && innerHeight===66,'compact connection window');
          if([...document.querySelector('#workspace-screen').children].filter(e=>e.getClientRects().length).map(e=>e.id).join()!=='connection-progress')throw Error('Connecting window shows workspace controls');
          await rpc('window.smoke.screenshot',{name:'connecting'});
          const settleWorkspace=async()=>{await new Promise(r=>requestAnimationFrame(r));await Promise.all(document.querySelector('#workspace-screen').getAnimations({subtree:true}).filter(a=>a.effect?.getTiming().iterations!==Infinity).map(a=>a.finished.catch(()=>{})));await new Promise(r=>requestAnimationFrame(r));};
          setWorkspacePhase('ready');showScreen('workspace');switchMode('maintenance');
          document.querySelector('#server-ingress').textContent='192.0.2.42';
          document.querySelector('#server-address').textContent='198.51.100.27';
          setResources({cpuPercent:2.6,memoryUsedBytes:1.2*1024**3,memoryTotalBytes:1.9*1024**3,diskUsedBytes:18.3*1024**3,diskTotalBytes:29.4*1024**3});
          const resourcePercents=[...document.querySelectorAll('#server-resources meter')].map(m=>Math.round(m.value));
          if(resourcePercents.join()!=='3,63,62')throw Error('Unexpected resource meter readings');
          document.querySelector('#update-login-password').hidden=false;
          document.querySelector('#disconnect-server').hidden=false;
          document.querySelector('#switch-server').hidden=false;
          document.querySelector('#host-state').textContent='已连接';
          document.querySelector('#claude-gateway-status').textContent='Claude 已接入';
          document.querySelector('#claude-gateway-status').classList.remove('inactive');
          await waitFor(()=>fits(900,700),'workspace window size');
          const box=selector=>document.querySelector(selector).getBoundingClientRect();
          const near=(a,b)=>Math.abs(a-b)<=1;
          const sidebar=box('.sidebar'),content=box('.workspace-main'),server=box('.connection-card'),network=box('.network-card');
          const workspace=document.querySelector('#workspace-screen');
          if(!near(sidebar.right,content.left)||!near(sidebar.top,content.top)||!near(server.left,network.left)||
             !near(server.right,network.right)||server.bottom>network.top||workspace.scrollWidth>workspace.clientWidth)
            throw Error('Workspace sidebar and page do not align');
          const centerY=r=>(r.top+r.bottom)/2;
          if(!near(centerY(box('#mount-guard-status')),centerY(box('#services-entry')))||
             box('#public-gateway-runtime').height||box('.workspace-bottom').height>38)throw Error('Unexpected macOS workspace footer layout');
          const sample={host:'192.0.2.42',username:'workspace',port:22};
          let selected;
          openServerPicker(sample,async()=>[sample,{...sample,host:'192.0.2.43'}],p=>{selected=p});
          await waitPanel('server-switch-dialog',1);
          await rpc('window.smoke.screenshot',{name:'server-switch'});
          document.querySelector('#server-switch-list .server-option:enabled').click();
          await waitPanel('',0);
          if(selected?.host!=='192.0.2.43')throw Error('Wrong saved server selected');
          if(getComputedStyle(document.querySelector('.window'),'::after').content!=='none')throw Error('Duplicate macOS border shown');
          if(getComputedStyle(document.querySelector('#public-gateway-footer')).display!=='none')throw Error('Extra gateway footer shown');
          await settleWorkspace();await rpc('window.smoke.screenshot',{name:'maintenance'});
          document.querySelector('#desktop-credentials').click();
          await waitPanel('desktop-credentials-dialog',1);
          const credentialValues=[...document.querySelectorAll('#desktop-credentials-fields code')].map(e=>e.textContent);
          if(credentialValues.join('|')!=='203.0.113.24|3389|demo-workspace|Demo-Password-Only')throw Error('Incorrect RDP credentials');
          await rpc('window.smoke.screenshot',{name:'dialog-desktop-credentials-dialog'});
          await rpc('window.smoke.closeDialog');
          await waitPanel('',0);
          await waitFor(()=>!document.querySelector('#desktop-credentials-fields').textContent,'desktop credentials cleared');
          switchMode('deployment');
          await settleWorkspace();await rpc('window.smoke.screenshot',{name:'deployment'});
          switchMode('maintenance');
          const entry=document.querySelector('#claude-desktop-manage');
          entry.disabled=false;
          entry.textContent='网关设置 · 有更新';
          document.querySelector('.maintenance-panel .page-scroll').scrollTop=10000;
          await rpc('window.smoke.screenshot',{name:'homepage'});
        }
        const desktopDialog=document.querySelector('#claude-desktop-dialog');
        const gatewayForm=document.querySelector('#safe-code-api-form');
        const gatewayButtons=[...gatewayForm.querySelectorAll('.config-footer button')];
        if(gatewayButtons.map(button=>button.textContent.trim()).join(',')!=='故障修复,部署网站,管理网关,更新网关,启用')
          throw Error('Unexpected gateway actions');
        const [repairButton,websiteButton,manageButton,updateButton,enableButton]=gatewayButtons;
        if(capture){
          gatewayForm.querySelector('#claude-desktop-dialog-state').textContent='公网已启用';
          gatewayForm.querySelector('#safe-code-api-progress').textContent='当前客户端包含新版网关。点击「更新网关」更新 VPS，保留已有 API Key。';
          websiteButton.disabled=false;
          updateButton.hidden=false;
          updateButton.disabled=false;
          enableButton.textContent='已启用';
          enableButton.disabled=true;
          manageButton.disabled=false;
        }
        desktopDialog.showModal();
        await waitPanel('claude-desktop-dialog',1);
        await waitFor(async()=>{
          const state=await rpc('window.smoke.dialog');
          return Math.abs(state.contentHeight-Math.max(120,Math.ceil(gatewayForm.getBoundingClientRect().height)))<=1;
        },'Public gateway window content height');
        repairButton.disabled=false;
        if(capture)await rpc('window.smoke.screenshot',{name:'desktop-access'});
        repairButton.click();
        await waitPanel('gateway-repair-dialog',2);
        const cloudRepair=document.querySelector('#gateway-repair-cloudcli');
        if(cloudRepair.checked)throw Error('CloudCLI repair must be opt-in');
        if(capture)await rpc('window.smoke.screenshot',{name:'dialog-gateway-repair'});
        cloudRepair.click();
        if(!cloudRepair.checked)throw Error('CloudCLI repair cannot be selected');
        document.querySelector('#gateway-repair-back').click();
        await waitPanel('claude-desktop-dialog',1);
        repairButton.click();
        await waitPanel('gateway-repair-dialog',2);
        if(cloudRepair.checked)throw Error('Repair selection was reused');
        document.querySelector('#gateway-repair-back').click();
        await waitPanel('claude-desktop-dialog',1);
        await rpc('window.gateway.open');
        await waitFor(async()=>{const state=await rpc('window.smoke.gateway');return state.ready&&state.visible;},'gateway window');
        const openedGateway=await rpc('window.smoke.gateway');
        const availableWidth=Math.min(1180,openedGateway.workWidth-24);
        const availableHeight=Math.min(730,openedGateway.workHeight-36,availableWidth*.72);
        if(Math.abs(openedGateway.width-availableWidth)>1||Math.abs(openedGateway.height-availableHeight)>1)throw Error('Unexpected gateway opening size '+openedGateway.width+' × '+openedGateway.height);
        const checkMetrics=state=>{
          const columns=state.metricColumns, step=columns[1]-columns[0];
          if(columns.length!==5||columns[0]<24||columns[0]>50||Math.abs(step-(state.width-52)/5)>5||
            columns.slice(1).some((x,i)=>Math.abs(x-columns[i]-step)>2))throw Error('Misaligned gateway metrics '+JSON.stringify(columns));
        };
        checkMetrics(openedGateway);
        const narrowWidth=Math.min(openedGateway.width,805);
        const narrowGateway=await rpc('window.smoke.gateway',{width:narrowWidth});
        if(Math.abs(narrowGateway.width-narrowWidth)>1)throw Error('Unable to check narrow gateway');
        checkMetrics(narrowGateway);
        const restoredGateway=await rpc('window.smoke.gateway',{width:openedGateway.width});
        if(Math.abs(restoredGateway.width-openedGateway.width)>1)throw Error('Gateway width was not restored');
        checkMetrics(restoredGateway);
        await rpc('window.smoke.gateway',{createKey:true});
        await waitFor(async()=>{const state=await rpc('window.smoke.gateway');return state.keyEditor;},'gateway key editor');
        await rpc('window.smoke.gateway',{cancelKey:true});
        await waitFor(async()=>{const state=await rpc('window.smoke.gateway');return !state.keyEditor;},'gateway key editor closed');
        if(capture){
          await rpc('window.smoke.screenshot',{name:'gateway'});
          await rpc('window.smoke.gatewayTab',{index:1});
          await rpc('window.smoke.screenshot',{name:'gateway-analysis'});
          await rpc('window.smoke.gatewayTab',{index:2});
          await rpc('window.smoke.screenshot',{name:'gateway-requests'});
          await rpc('window.smoke.gatewayTab',{index:0});
        }
        const gateway=await rpc('window.smoke.gateway',{move:true});
        if(!gateway.native||!gateway.landscape||!gateway.moved||!gateway.parentUnmoved)throw Error('Gateway window is not independently movable');
        await rpc('window.smoke.gateway',{directory:true});
        await waitFor(()=>rpc('window.smoke.gateway',{bindingChoices:true}),'both gateway binding actions');
        if(capture)await rpc('window.smoke.screenshot',{name:'gateway-binding'});
        const child=await rpc('window.smoke.gateway',{switchTarget:'child'});
        if(!child.sameDocument||child.selected!=='b'.repeat(32))throw Error('Child gateway selection failed');
        if(capture)await rpc('window.smoke.screenshot',{name:'gateway-child'});
        const parent=await rpc('window.smoke.gateway',{switchTarget:'local'});
        if(!parent.sameDocument||parent.selected!=='local')throw Error('Return to main gateway failed');
        if(!await rpc('window.smoke.gateway',{close:true}))throw Error('Gateway window did not close');
        await waitPanel('claude-desktop-dialog',1);
        await rpc('window.smoke.closeDialog');
        await waitPanel('',0);
        showScreen('api');
        const apiGateway=document.querySelector('#api-manage-gateway');
        apiGateway.disabled=false;
        await apiGateway.onclick();
        await waitFor(async()=>{const state=await rpc('window.smoke.gateway');return state.ready&&state.visible;},'API gateway shortcut');
        if(document.querySelector('#api-screen').hidden)throw Error('Gateway shortcut replaced the API screen');
        if(!await rpc('window.smoke.gateway',{close:true}))throw Error('API gateway window did not close');
        showScreen('login');document.querySelector('#ip').value='127.0.0.1';document.querySelector('#ip').dispatchEvent(new Event('input'));document.querySelector('#username').value='';document.querySelector('#password').value='';await document.querySelector('#login-form').onsubmit({preventDefault(){}});switchMode('maintenance');
        if(!document.querySelector('#developer-preview'))throw Error('Preview was not explicitly labeled');
        if(!document.querySelector('#codex-launch').disabled||!document.querySelector('#bridge-start').disabled)throw Error('Windows adapter enabled on Mac');
        if(document.querySelector('.host-risk small').textContent.includes('Windows'))throw Error('Windows permission copy retained');
        if(document.body.innerText.includes('客户端核心模块加载失败'))throw Error('Startup fallback displayed');
        if(capture){
          await rpc('window.smoke.screenshot',{name:'status'});
          await rpc('window.smoke.screenshot',{name:'status-key'});
        }
        return {success:true,nativeBridge:true,readOnlyStartup:true,languageInstallRestore:testLanguage,unauthenticatedRejected:denied,nativeDialogWindows:all.length+2,nestedNativeDialogs:true,gatewayWindow:true,apiGatewayShortcut:true,childGateway:child,parentGateway:parent,gatewayWidth:openedGateway.width,gatewayHeight:openedGateway.height,windowsAdapterDisabled:true,platform:window.__safeCodePlatform};
        """
        let available = window.contentRect(forFrameRect:window.screen?.visibleFrame ?? window.frame)
        web.callAsyncJavaScript(script,arguments:["capture":captureSmokeScreenshots,"seedLanguage":seedLanguage,
            "screenContentWidth":available.width,"screenContentHeight":available.height],in:nil,in:.page){[weak self] result in
            guard let self=self,let output=self.smokeOutput else{return}
            switch result {
            case .success(let value):
                guard let view=self.servicesWeb,self.servicesWindow?.title=="更新与反馈" else{
                    self.fail("Services native window did not open");self.quit();return
                }
                let check="""
                await window.safeCodeRefreshPreferences();
                const dialog=document.querySelector('#services-dialog');
                if(!dialog.open||getComputedStyle(dialog.querySelector('.titlebar')).display!=='none')throw Error('Services native title layout failed');
                if(document.querySelector('#settings-usage-consent').checked||document.querySelector('#settings-diagnostics-consent').checked)throw Error('Unexpected default checkmarks');
                if(!document.querySelector('#usage-recipient').textContent.includes('目前不会上传'))throw Error('Recipient status unavailable');
                if(!document.querySelector('#feedback-send').disabled)throw Error('Isolated feedback must remain disabled');
                return true;
                """
                view.callAsyncJavaScript(check,arguments:[:],in:nil,in:.page){[weak self] result in
                    guard let self=self else{return}
                    if case .failure(let error)=result {self.fail(error.localizedDescription);self.quit();return}
                    var report=value as? [String:Any] ?? [:];report["servicesNativeWindow"]=true
                    let finish = {
                        try? Data(json(report).utf8).write(to:output)
                        self.web.takeSnapshot(with:nil){image,_ in
                            if let image,let tiff=image.tiffRepresentation,let bitmap=NSBitmapImageRep(data:tiff),
                               let data=bitmap.representation(using:.png,properties:[:]){
                                try? data.write(to:output.appendingPathExtension("png"))
                            }
                            self.quit()
                        }
                    }
                    if self.captureSmokeScreenshots {
                        view.takeSnapshot(with:nil){image,_ in
                            if let image,let tiff=image.tiffRepresentation,let bitmap=NSBitmapImageRep(data:tiff),
                               let data=bitmap.representation(using:.png,properties:[:]){
                                try? data.write(to:output.deletingLastPathComponent().appendingPathComponent("services.png"))
                            }
                            finish()
                        }
                    }else{finish()}
                }
            case .failure(let error):
                let detail = (error as NSError).userInfo["WKJavaScriptExceptionMessage"] as? String
                self.fail(detail ?? error.localizedDescription)
                self.quitting=true;self.backend?.terminate();NSApp.terminate(nil)
            }
        }
    }
}
@main
struct SafeCodeApp {
    @MainActor static func main() {
        let app=NSApplication.shared
        let delegate=AppDelegate()
        app.setActivationPolicy(.regular)
        app.delegate=delegate
        withExtendedLifetime(delegate) {app.run()}
    }
}
