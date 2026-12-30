# Airway for Windows x64

Windows desktop client for managing VLESS profiles, split routing, and optional local network helpers. This source snapshot builds the client only. It is unsigned and has no affiliation with or approval from SignPath.

## Build
Run ./build.ps1 with PowerShell 7 on Windows x64 with .NET Framework 4.8 and WPF. Output is payload/Airway.exe. GitHub Actions builds the same unsigned client. No signing credentials are required.

## Runtime
The client requires administrator privileges. It can change system proxy settings and routes. Local media and messaging helpers are enabled by default when available. External components are not distributed here. Full functionality requires compatible sing-box.exe, xray.exe and libcronet.dll beside the client, Telegram/TgWsProxy_windows.exe and Media/{bin,lua,lists} with matching general*.bat profile names. services.json lists supported media profiles and checksums. Review third-party sources and licenses separately before distribution. Do not run with untrusted executables.

## Privacy
Settings are stored locally under LocalAppData/Airway using Windows current-user encryption. Import contacts the supplied subscription provider. Connectivity checks may contact Google and Cloudflare and disclose the connecting IP. VPN providers and local helpers process traffic. Never post credentials, subscription URLs, settings, screenshots or raw logs in public issues.
