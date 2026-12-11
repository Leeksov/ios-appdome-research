# Network protection — 5.26 (legacy)

> **Legacy (5.26).** 6.27 uses OpenSSL with embedded CA anchors; proxy / SSL-inspection / pinning modules exist only in 6.26.10882: see [network-6.27](../architecture/network-6.27.md).
> See also the [corrections to legacy notes](../versions/README.md#corrections-to-legacy-notes).

## Modules

| Module | GOT | Purpose |
|---|---|---|
| `APPDOME_SSL_INSPECT_available` | 0xC2C048 | SSL inspection |
| `APPDOME_NETINFRA_SSL_TERM_CERT_available` | 0xC2C040 | SSL termination certificate |
| `APPDOME_IOS_NETWORK_SWIFT_EXTENSION_available` | 0xC2C038 | Swift network extension |

## 1. SSL Pinning

### APIs used (from Mach-O imports, not encrypted):

| Constant | Purpose |
|---|---|
| `kCFStreamPropertySSLPeerTrust` | Get SecTrust from peer |
| `kCFStreamPropertySSLSettings` | SSL settings |
| `kCFStreamSSLValidatesCertificateChain` | Certificate chain validation |
| `NSURLAuthenticationMethodServerTrust` | Server trust authentication |
| `kCFHTTPVersion1_1` | HTTP version |
| `kCFStreamPropertySSLPeerTrust` | Peer trust evaluation |

### Mechanism:
```
1. URLSession delegate: didReceiveChallenge
2. Extract SecTrust from challenge
3. SecTrustEvaluateWithError(trust, &error)
4. Compare leaf certificate against pinned one
5. Verify chain up to root CA
6. On mismatch → cancel challenge → drop connection
```

## 2. Network Hook Detection

### Intercepted frameworks:

From ObjC property strings in the binary:

| Property | What is monitored |
|---|---|
| `wereUrlSessionTaskHooksInstalled` | NSURLSessionTask |
| `wereUrlSessionDelegateHooksInstalled` | NSURLSessionDelegate |
| `wereURLConnectionHooksHandled` | NSURLConnection (deprecated) |
| `wereUploadHooksInstalled` | Upload tasks |
| `wereUIWebViewHooksHandled` | UIWebView (deprecated) |
| `wereWKWebViewHooksInstalled` | WKWebView |
| `wereWKWebViewConfigurationHooksInstalled` | WKWebViewConfiguration |
| `wereNSURLProtocolHooksHandled` | NSURLProtocol |
| `wereSFAuthenticationSessionHooksHandled` | SFAuthenticationSession |
| `wereSFSafariViewControllerHooksHandled` | SFSafariViewController |
| `wereURLRequestsCertsHooksInstalled` | URLRequest certificate handling |

### How hooks are detected:

For each network API:
```
1. dladdr(method_implementation) → get Dl_info
2. Check dli_fname — which module the implementation comes from
3. Original: from CFNetwork.framework / Foundation.framework
4. Hooked: from MobileSubstrate.dylib / FridaGadget.dylib / unknown
5. If not from a system framework → hook detected
```

## 3. Custom Networking (self-imports)

| Function | GOT | Purpose |
|---|---|---|
| `_custom_stm_connect_method` | 0xC2C380 | Custom method for connecting to server |
| `_custom_stm_gateway_read` | 0xC2C388 | Read via Appdome gateway |
| `_custom_stm_gateway_write` | 0xC2C390 | Write via Appdome gateway |
| `_should_block_undefined_hosts` | 0xC2C3E0 | Block unknown hosts |

### STM (Secure Tunnel Manager):
Appdome can redirect traffic through its own secure tunnel:
- Application-level encryption (on top of TLS)
- Certificate validation on the gateway side
- Filtering by host whitelist

## 4. HTTP Redirect Protection

From binary strings: `onDismissHTTPRedirection:` — redirect handling with validation.

## 5. ObjC Classes Used for Networking

From unencrypted Mach-O imports:

| Class | Purpose |
|---|---|
| `NSURLSession` | Main HTTP client |
| `NSURLSessionConfiguration` | Session configuration |
| `NSURLSessionDataTask` | Regular requests |
| `NSURLSessionDownloadTask` | Downloads |
| `NSURLSessionUploadTask` | Uploads to server |
| `NSURLSessionStreamTask` | Streaming |
| `NSURLRequest` / `NSMutableURLRequest` | HTTP requests |
| `NSURLResponse` / `NSHTTPURLResponse` | HTTP responses |
| `NSURLConnection` | Legacy HTTP client |
| `NSURLProtocol` | Protocol interception |
| `NSURLComponents` / `NSURLQueryItem` | URL parsing |
| `NSURLCache` | Caching |
| `NSURLCredential` | Credentials |
| `NSURLProtectionSpace` | Protection space |
| `NSURLAuthenticationChallenge` | Auth challenge |
