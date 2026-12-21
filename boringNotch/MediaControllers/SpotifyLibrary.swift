import AuthenticationServices
import CryptoKit
import SwiftUI

/// A public Spotify client. Credentials stay in memory for this launch only.
@MainActor
final class SpotifyLibrary: NSObject, ObservableObject, ASWebAuthenticationPresentationContextProviding {
    static let shared = SpotifyLibrary()
    static let redirect = "boringnotch-spotify://callback"
    @Published private(set) var connected = false
    @Published private(set) var connecting = false
    @Published var message: String?

    private var browser: ASWebAuthenticationSession?
    private var clientID = ""
    private var access = ""
    private var refresh: String?
    private var expires = Date.distantPast
    private var generation = UUID()
    private var anchor: NSWindow?

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        anchor ?? ASPresentationAnchor()
    }

    private static func base64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    func connect(_ id: String) {
        guard !connecting else { return }
        guard id.range(of: "^[a-zA-Z0-9]{32}$", options: .regularExpression) != nil else {
            message = "Expected the 32-character Client ID from your Spotify Developer Dashboard."
            return
        }
        clientID = id
        message = nil
        let state = UUID().uuidString
        let verifier = Self.base64URL(Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
        let challenge = Self.base64URL(Data(SHA256.hash(data: Data(verifier.utf8))))
        var url = URLComponents(string: "https://accounts.spotify.com/authorize")!
        url.queryItems = [
            "client_id": id, "redirect_uri": Self.redirect, "response_type": "code",
            "scope": "user-library-read user-library-modify", "state": state,
            "code_challenge_method": "S256", "code_challenge": challenge
        ].map { URLQueryItem(name: $0.key, value: $0.value) }
        anchor = SettingsWindowController.shared.window ?? NSApp.keyWindow
        let session = ASWebAuthenticationSession(url: url.url!, callbackURLScheme: "boringnotch-spotify") {
            [weak self] callback, error in
            Task { @MainActor in
                guard let self else { return }
                defer {
                    self.browser = nil
                    self.anchor = nil
                    self.connecting = false
                }
                if let error {
                    self.message = (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin
                        ? "Sign-in closed before Spotify returned. If the browser showed INVALID_CLIENT, check the Client ID and saved redirect URI."
                        : "Could not start Spotify sign-in: " + error.localizedDescription
                    return
                }
                guard let callback, callback.host == "callback",
                      let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems,
                      items.first(where: { $0.name == "state" })?.value == state else {
                    self.message = "Spotify returned an unexpected callback. Please reconnect."
                    return
                }
                guard let code = items.first(where: { $0.name == "code" })?.value else {
                    self.message = items.contains(where: { $0.name == "error" && $0.value == "access_denied" })
                        ? "Spotify access was denied. Connect again and approve library access."
                        : "Spotify did not return a sign-in code. Check your app settings."
                    return
                }
                do {
                    try await self.exchange(["grant_type": "authorization_code", "code": code,
                                             "code_verifier": verifier, "redirect_uri": Self.redirect])
                    UserDefaults.standard.set(id, forKey: "spotifyPublicClientID")
                    self.connected = true
                } catch {
                    self.message = "Sign-in failed. Check your Spotify client ID and redirect URI."
                }
            }
        }
        session.presentationContextProvider = self
        browser = session
        connecting = true
        if !session.start() {
            connecting = false
            browser = nil
            anchor = nil
            message = "Could not open Spotify sign-in."
        }
    }

    func disconnect() {
        generation = UUID()
        connected = false
        access = ""
        refresh = nil
        expires = .distantPast
        message = nil
    }

    private struct Token: Decodable {
        let access_token: String
        let refresh_token: String?
        let expires_in: Int
    }

    struct Failure: LocalizedError {
        let errorDescription: String?
        let retryAfter: Int?

        init(_ message: String, retryAfter: Int? = nil) {
            errorDescription = message
            self.retryAfter = retryAfter
        }
    }

    private func validate(_ response: URLResponse, refreshing: Bool = false) throws {
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        let status = http.statusCode
        let operation = refreshing ? "Spotify sign-in" : "Liked Songs"
        switch status {
        case 200..<300: return
        case 400...401 where refreshing || status == 401:
            disconnect()
            message = "Spotify session expired (HTTP \(status)). Connect again."
            throw URLError(.userAuthenticationRequired)
        case 403:
            throw Failure("\(operation) denied (HTTP 403). Check Spotify app access and library permissions.")
        case 429:
            let delay = max(1, Int(http.value(forHTTPHeaderField: "Retry-After") ?? "") ?? 30)
            throw Failure("Spotify rate limit (HTTP 429). Wait \(delay) seconds.", retryAfter: delay)
        case 408, 500...599:
            throw Failure("\(operation) temporarily unavailable (HTTP \(status)).", retryAfter: 1)
        default:
            throw Failure("\(operation) failed (HTTP \(status)).")
        }
    }

    private func exchange(_ fields: [String: String]) async throws {
        let current = generation
        var form = URLComponents()
        form.queryItems = (fields.merging(["client_id": clientID]) { _, new in new }).map { URLQueryItem(name: $0.key, value: $0.value) }
        var request = URLRequest(url: URL(string: "https://accounts.spotify.com/api/token")!)
        request.timeoutInterval = 5
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = form.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B").data(using: .utf8)
        let (data, response) = try await URLSession.shared.data(for: request)
        guard current == generation else { throw CancellationError() }
        try validate(response, refreshing: true)
        let token = try JSONDecoder().decode(Token.self, from: data)
        access = token.access_token
        refresh = token.refresh_token ?? refresh
        expires = Date().addingTimeInterval(TimeInterval(token.expires_in) - 60)
    }

    func liked(_ uri: String, save: Bool = false) async throws -> Bool {
        guard connected else { throw URLError(.userAuthenticationRequired) }
        let current = generation
        if expires <= Date() {
            guard let refresh else {
                disconnect()
                throw URLError(.userAuthenticationRequired)
            }
            try await exchange(["grant_type": "refresh_token", "refresh_token": refresh])
        }
        try Task.checkCancellation()
        var url = URLComponents(string: "https://api.spotify.com/v1/me/library")!
        if !save { url.path += "/contains" }
        url.queryItems = [URLQueryItem(name: "uris", value: uri)]
        var request = URLRequest(url: url.url!, cachePolicy: .reloadIgnoringLocalCacheData)
        request.timeoutInterval = 5
        request.httpMethod = save ? "PUT" : "GET"
        request.setValue("Bearer " + access, forHTTPHeaderField: "Authorization")
        let (data, response) = try await URLSession.shared.data(for: request)
        guard current == generation else { throw CancellationError() }
        try Task.checkCancellation()
        try validate(response)
        if save { return true }
        guard let liked = try JSONDecoder().decode([Bool].self, from: data).first else {
            throw URLError(.cannotParseResponse)
        }
        return liked
    }
}
